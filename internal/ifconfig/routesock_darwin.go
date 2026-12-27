//go:build darwin

package ifconfig

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const (
	rtMsghdrLen   = 92 // struct rt_msghdr, checked against unix.SizeofRtMsghdr
	sockaddrDlLen = 20 // struct sockaddr_dl with the minimum 12 data bytes
	// rtSeq is the sequence number of every routing message. Replies are
	// not read (the write's error is the kernel's answer), so it is only
	// informational.
	rtSeq = 1
)

// AddRoute routes dst through the interface, like
// "route add -net <dst> -interface <ifname>".
func AddRoute(ifname string, dst netip.Prefix) error {
	if err := validPrefix(dst); err != nil {
		return opError("add route", ifname, err)
	}
	idx, err := ifIndex(ifname)
	if err == nil {
		msg := encodeRouteAdd(dst, idx, rtSeq)
		err = withRouteSocket(func(fd int) error {
			// The kernel reports the result of a routing message as the
			// error of the write itself.
			_, err := unix.Write(fd, msg)
			return err
		})
	}
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return opError("add route "+dst.String(), ifname, err)
	}
	return nil
}

// DeleteRoute removes the route to dst through the interface, as added by
// AddRoute. A route that does not exist is not an error.
func DeleteRoute(ifname string, dst netip.Prefix) error {
	if err := validPrefix(dst); err != nil {
		return opError("delete route", ifname, err)
	}
	idx, err := ifIndex(ifname)
	if err == nil {
		msg := encodeRoute(unix.RTM_DELETE, dst, idx, rtSeq)
		err = withRouteSocket(func(fd int) error {
			_, err := unix.Write(fd, msg)
			return err
		})
	}
	if err != nil && !errors.Is(err, unix.ESRCH) {
		return opError("delete route "+dst.String(), ifname, err)
	}
	return nil
}

// encodeRouteAdd builds an RTM_ADD message; see encodeRoute.
func encodeRouteAdd(dst netip.Prefix, ifindex int, seq int32) []byte {
	return encodeRoute(unix.RTM_ADD, dst, ifindex, seq)
}

// encodeRoute builds an RTM_ADD or RTM_DELETE message: struct rt_msghdr followed by
// the destination, gateway (the interface, as sockaddr_dl) and netmask
// socket addresses, each padded to 4 bytes.
//
//	u_short rtm_msglen;  // 0
//	u_char  rtm_version; // 2
//	u_char  rtm_type;    // 3
//	u_short rtm_index;   // 4
//	int     rtm_flags;   // 8
//	int     rtm_addrs;   // 12
//	pid_t   rtm_pid;     // 16
//	int     rtm_seq;     // 20
//	int     rtm_errno;   // 24
//	int     rtm_use;     // 28
//	u_int32_t rtm_inits; // 32
//	struct rt_metrics rtm_rmx; // 36, 56 bytes
func encodeRoute(typ byte, dst netip.Prefix, ifindex int, seq int32) []byte {
	dst = dst.Masked()
	saLen := sockaddrInLen
	if dst.Addr().Is6() {
		saLen = sockaddrIn6Len
	}
	total := rtMsghdrLen + roundup(saLen) + roundup(sockaddrDlLen) + roundup(saLen)
	b := make([]byte, total)
	binary.LittleEndian.PutUint16(b[0:], uint16(total))
	b[2] = unix.RTM_VERSION
	b[3] = typ
	binary.LittleEndian.PutUint16(b[4:], uint16(ifindex))
	binary.LittleEndian.PutUint32(b[8:], unix.RTF_UP|unix.RTF_STATIC)
	binary.LittleEndian.PutUint32(b[12:], unix.RTA_DST|unix.RTA_GATEWAY|unix.RTA_NETMASK)
	binary.LittleEndian.PutUint32(b[20:], uint32(seq))

	off := rtMsghdrLen
	putSockaddr(b[off:], dst.Addr())
	off += roundup(saLen)
	putSockaddrDl(b[off:], ifindex)
	off += roundup(sockaddrDlLen)
	putSockaddr(b[off:], prefixMask(dst))
	return b
}

func putSockaddr(b []byte, a netip.Addr) {
	if a.Is4() {
		putSockaddrIn(b, a)
	} else {
		putSockaddrIn6(b, a)
	}
}

// putSockaddrDl writes struct sockaddr_dl {len, family, index, type, nlen,
// alen, slen, data[12]} naming the interface by index only.
func putSockaddrDl(b []byte, ifindex int) {
	b[0] = sockaddrDlLen
	b[1] = unix.AF_LINK
	binary.LittleEndian.PutUint16(b[2:], uint16(ifindex))
}

// roundup pads socket address lengths in routing messages to 4 bytes.
func roundup(n int) int { return (n + 3) &^ 3 }

func withRouteSocket(f func(fd int) error) error {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return f(fd)
}

// DefaultInterface returns the interface of the default route for IPv4 or
// IPv6, skipping the interface named exclude and interfaces that are
// down. Only unscoped default routes count: macOS also keeps an
// interface-scoped default route per interface (RTF_IFSCOPE, "I" in
// netstat), which says nothing about where traffic goes.
func DefaultInterface(v6 bool, exclude string) (string, error) {
	fam := unix.AF_INET
	if v6 {
		fam = unix.AF_INET6
	}
	// sysctl {CTL_NET, PF_ROUTE, 0, <family>, NET_RT_DUMP, 0}: the raw
	// routing table, parsed below.
	b, err := route.FetchRIB(fam, route.RIBTypeRoute, 0)
	if err != nil {
		return "", fmt.Errorf("ifconfig: listing routes: %w", err)
	}
	return pickDefault(parseDefaultRoutes(b, byte(fam)), exclude, interfaceName)
}

// rtaxMax is the number of socket address slots in a routing message.
const rtaxMax = 8

// parseDefaultRoutes picks the default routes out of a NET_RT_DUMP
// result: up, not host routes, not interface-scoped, destination
// unspecified with an empty or zero netmask, in table order.
func parseDefaultRoutes(b []byte, fam byte) []defaultRoute {
	var out []defaultRoute
	for len(b) >= rtMsghdrLen {
		l := int(binary.LittleEndian.Uint16(b[0:]))
		if l < rtMsghdrLen || l > len(b) {
			break
		}
		m := b[:l]
		b = b[l:]
		if m[2] != unix.RTM_VERSION {
			continue
		}
		index := int(binary.LittleEndian.Uint16(m[4:]))
		flags := binary.LittleEndian.Uint32(m[8:])
		addrs := binary.LittleEndian.Uint32(m[12:])
		if flags&unix.RTF_UP == 0 || flags&(unix.RTF_HOST|unix.RTF_IFSCOPE) != 0 || index == 0 {
			continue
		}
		var sas [rtaxMax][]byte
		for i, rest := 0, m[rtMsghdrLen:]; i < rtaxMax; i++ {
			if addrs&(1<<i) == 0 {
				continue
			}
			if len(rest) == 0 {
				break
			}
			n := int(rest[0])
			if n > len(rest) {
				break
			}
			sas[i] = rest[:n]
			step := 4 // an empty socket address takes 4 bytes
			if n > 0 {
				step = roundup(n)
			}
			rest = rest[min(step, len(rest)):]
		}
		if !unspecified(sas[0], fam) || !zeroMask(sas[2]) {
			continue
		}
		out = append(out, defaultRoute{index: index})
	}
	return out
}

// unspecified reports whether sa is the unspecified address of family fam.
func unspecified(sa []byte, fam byte) bool {
	switch {
	case len(sa) < 2 || sa[1] != fam:
		return false
	case fam == unix.AF_INET && len(sa) >= 8:
		return isZero(sa[4:8])
	case fam == unix.AF_INET6 && len(sa) >= 24:
		return isZero(sa[8:24])
	}
	return false
}

// zeroMask reports whether a netmask socket address is absent, empty or
// all zero (a /0 mask).
func zeroMask(sa []byte) bool {
	if len(sa) <= 2 {
		return true
	}
	return isZero(sa[2:])
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
