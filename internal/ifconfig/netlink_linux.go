//go:build linux

package ifconfig

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Netlink structures are in host byte order (binary.NativeEndian);
// addresses are in network byte order.

const (
	nlmsghdrLen  = 16
	ifinfomsgLen = 16
	ifaddrmsgLen = 8
	rtmsgLen     = 12
	rtattrLen    = 4
	nlTimeout    = 5 * time.Second
	// nlSeq is the sequence number of every request. Each request uses
	// its own socket and only that socket's reply is read, so a constant
	// is enough to match the reply.
	nlSeq = 1
)

func align4(n int) int { return (n + 3) &^ 3 }

// rtattr encodes one route attribute, padded to 4 bytes.
func rtattr(typ uint16, data []byte) []byte {
	b := make([]byte, align4(rtattrLen+len(data)))
	binary.NativeEndian.PutUint16(b[0:], uint16(rtattrLen+len(data)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[rtattrLen:], data)
	return b
}

func u32(v uint32) []byte {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	return b
}

// nlMessage prepends the netlink header to body.
func nlMessage(typ, flags uint16, seq uint32, body ...[]byte) []byte {
	n := nlmsghdrLen
	for _, b := range body {
		n += len(b)
	}
	msg := make([]byte, nlmsghdrLen, n)
	binary.NativeEndian.PutUint32(msg[0:], uint32(n))
	binary.NativeEndian.PutUint16(msg[4:], typ)
	binary.NativeEndian.PutUint16(msg[6:], flags|unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(msg[8:], seq)
	binary.NativeEndian.PutUint32(msg[12:], 0) // port ID: kernel assigns
	for _, b := range body {
		msg = append(msg, b...)
	}
	return msg
}

func ifinfomsg(index int, flags, change uint32) []byte {
	b := make([]byte, ifinfomsgLen)
	b[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	binary.NativeEndian.PutUint32(b[8:], flags)
	binary.NativeEndian.PutUint32(b[12:], change)
	return b
}

func family(a netip.Addr) byte {
	if a.Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

// netlinkDo sends one request and waits for its acknowledgement.
func netlinkDo(typ, flags uint16, body ...[]byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	tv := unix.NsecToTimeval(nlTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	const seq = nlSeq
	if err := unix.Sendto(fd, nlMessage(typ, flags, seq, body...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) {
				return errors.New("netlink: no reply from the kernel")
			}
			return err
		}
		if done, err := parseAck(buf[:n], seq); done {
			return err
		}
	}
}

// parseAck looks for the NLMSG_ERROR reply to seq. done is false if b does
// not contain it.
func parseAck(b []byte, seq uint32) (done bool, err error) {
	for len(b) >= nlmsghdrLen {
		l := int(binary.NativeEndian.Uint32(b[0:]))
		if l < nlmsghdrLen || l > len(b) {
			return true, errors.New("netlink: malformed reply")
		}
		typ, mseq := binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint32(b[8:])
		if mseq == seq && typ == unix.NLMSG_ERROR {
			if l < nlmsghdrLen+4 {
				return true, errors.New("netlink: short error message")
			}
			if errno := int32(binary.NativeEndian.Uint32(b[nlmsghdrLen:])); errno != 0 {
				return true, syscall.Errno(-errno)
			}
			return true, nil
		}
		b = b[min(align4(l), len(b)):]
	}
	return false, nil
}

// ignoreExist treats "already exists" as success.
func ignoreExist(err error) error {
	if errors.Is(err, unix.EEXIST) {
		return nil
	}
	return err
}

// SetMTU sets the interface MTU.
func SetMTU(ifname string, mtu int) error {
	idx, err := ifIndex(ifname)
	if err == nil {
		err = netlinkDo(unix.RTM_NEWLINK, 0, ifinfomsg(idx, 0, 0), rtattr(unix.IFLA_MTU, u32(uint32(mtu))))
	}
	if err != nil {
		return opError("set MTU", ifname, err)
	}
	return nil
}

// SetUp brings the interface up.
func SetUp(ifname string) error {
	idx, err := ifIndex(ifname)
	if err == nil {
		err = netlinkDo(unix.RTM_NEWLINK, 0, ifinfomsg(idx, unix.IFF_UP, unix.IFF_UP))
	}
	if err != nil {
		return opError("bring up", ifname, err)
	}
	return nil
}

// AddAddr adds p (address and prefix length) to the interface. The kernel
// also adds the route for the prefix. IPv6 addresses skip duplicate
// address detection so they are usable at once.
func AddAddr(ifname string, p netip.Prefix) error {
	if err := validPrefix(p); err != nil {
		return opError("add address", ifname, err)
	}
	idx, err := ifIndex(ifname)
	if err == nil {
		err = ignoreExist(netlinkDo(unix.RTM_NEWADDR, unix.NLM_F_CREATE|unix.NLM_F_EXCL, addrRequest(idx, p)...))
	}
	if err != nil {
		return opError("add address "+p.String(), ifname, err)
	}
	return nil
}

// AddRoute routes dst through the interface.
func AddRoute(ifname string, dst netip.Prefix) error {
	if err := validPrefix(dst); err != nil {
		return opError("add route", ifname, err)
	}
	idx, err := ifIndex(ifname)
	if err == nil {
		err = ignoreExist(netlinkDo(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, routeRequest(idx, dst)...))
	}
	if err != nil {
		return opError("add route "+dst.String(), ifname, err)
	}
	return nil
}

// addrRequest is the body of RTM_NEWADDR: ifaddrmsg, IFA_LOCAL and
// IFA_ADDRESS.
func addrRequest(idx int, p netip.Prefix) [][]byte {
	a := p.Addr()
	msg := make([]byte, ifaddrmsgLen)
	msg[0] = family(a)
	msg[1] = byte(p.Bits())
	if a.Is6() {
		msg[2] = unix.IFA_F_NODAD
	}
	msg[3] = unix.RT_SCOPE_UNIVERSE
	binary.NativeEndian.PutUint32(msg[4:], uint32(idx))
	return [][]byte{msg, rtattr(unix.IFA_LOCAL, a.AsSlice()), rtattr(unix.IFA_ADDRESS, a.AsSlice())}
}

// routeRequest is the body of RTM_NEWROUTE: rtmsg, RTA_DST and RTA_OIF.
func routeRequest(idx int, dst netip.Prefix) [][]byte {
	dst = dst.Masked()
	msg := make([]byte, rtmsgLen)
	msg[0] = family(dst.Addr())
	msg[1] = byte(dst.Bits())
	msg[4] = unix.RT_TABLE_MAIN
	msg[5] = unix.RTPROT_BOOT
	msg[6] = unix.RT_SCOPE_LINK
	msg[7] = unix.RTN_UNICAST
	return [][]byte{msg, rtattr(unix.RTA_DST, dst.Addr().AsSlice()), rtattr(unix.RTA_OIF, u32(uint32(idx)))}
}

// DeleteRoute removes the route to dst through the interface, as added by
// AddRoute. A route that does not exist is not an error.
func DeleteRoute(ifname string, dst netip.Prefix) error {
	if err := validPrefix(dst); err != nil {
		return opError("delete route", ifname, err)
	}
	idx, err := ifIndex(ifname)
	if err == nil {
		err = netlinkDo(unix.RTM_DELROUTE, 0, routeRequest(idx, dst)...)
		if errors.Is(err, unix.ESRCH) {
			err = nil
		}
	}
	if err != nil {
		return opError("delete route "+dst.String(), ifname, err)
	}
	return nil
}

// DefaultInterface returns the interface of the default route (prefix
// length 0) of the main table for IPv4 or IPv6, preferring the lowest
// metric and skipping the interface named exclude and routes whose link
// is down.
func DefaultInterface(v6 bool, exclude string) (string, error) {
	fam := byte(unix.AF_INET)
	if v6 {
		fam = unix.AF_INET6
	}
	req := make([]byte, rtmsgLen)
	req[0] = fam
	msgs, err := netlinkDump(unix.RTM_GETROUTE, req)
	if err != nil {
		return "", fmt.Errorf("ifconfig: listing routes: %w", err)
	}
	return pickDefault(defaultRoutes(msgs, fam), exclude, interfaceName)
}

// RTNH flags in rtm_flags marking an unusable route.
const (
	rtnhFDead     = 0x1
	rtnhFLinkdown = 0x10
)

// defaultRoutes picks the usable unicast default routes of the main table
// out of RTM_NEWROUTE messages (without their netlink header).
func defaultRoutes(msgs [][]byte, fam byte) []defaultRoute {
	var out []defaultRoute
	for _, m := range msgs {
		if len(m) < rtmsgLen || m[0] != fam || m[1] != 0 || m[7] != unix.RTN_UNICAST {
			continue
		}
		if binary.NativeEndian.Uint32(m[8:])&(rtnhFDead|rtnhFLinkdown) != 0 {
			continue
		}
		table := uint32(m[4])
		r := defaultRoute{}
		for attrs := m[rtmsgLen:]; len(attrs) >= rtattrLen; {
			l := int(binary.NativeEndian.Uint16(attrs[0:]))
			if l < rtattrLen || l > len(attrs) {
				break
			}
			typ, data := binary.NativeEndian.Uint16(attrs[2:]), attrs[rtattrLen:l]
			switch {
			case typ == unix.RTA_TABLE && len(data) >= 4:
				table = binary.NativeEndian.Uint32(data)
			case typ == unix.RTA_OIF && len(data) >= 4:
				r.index = int(binary.NativeEndian.Uint32(data))
			case typ == unix.RTA_PRIORITY && len(data) >= 4:
				r.metric = binary.NativeEndian.Uint32(data)
			case typ == unix.RTA_MULTIPATH && len(data) >= 8 && r.index == 0:
				// struct rtnexthop {len u16, flags u8, hops u8, ifindex i32}
				if data[2]&(rtnhFDead|rtnhFLinkdown) == 0 {
					r.index = int(binary.NativeEndian.Uint32(data[4:]))
				}
			}
			attrs = attrs[min(align4(l), len(attrs)):]
		}
		if table == unix.RT_TABLE_MAIN && r.index != 0 {
			out = append(out, r)
		}
	}
	sortDefaultRoutes(out)
	return out
}

// netlinkDump sends a dump request and returns the bodies of the reply
// messages.
func netlinkDump(typ uint16, body ...[]byte) ([][]byte, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	// an Android app may not bind one (Android 11): sending binds it
	unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	tv := unix.NsecToTimeval(nlTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	msg := nlMessage(typ, unix.NLM_F_DUMP, nlSeq, body...)
	// a dump ends with NLMSG_DONE; no acknowledgement is wanted
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out [][]byte
	buf := make([]byte, 32768)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) {
				return nil, errors.New("netlink: no reply from the kernel")
			}
			return nil, err
		}
		msgs, done, err := parseDump(buf[:n], nlSeq)
		if err != nil {
			return nil, err
		}
		out = append(out, msgs...)
		if done {
			return out, nil
		}
	}
}

// parseDump splits a dump reply into message bodies. done reports
// NLMSG_DONE.
func parseDump(b []byte, seq uint32) (msgs [][]byte, done bool, err error) {
	for len(b) >= nlmsghdrLen {
		l := int(binary.NativeEndian.Uint32(b[0:]))
		if l < nlmsghdrLen || l > len(b) {
			return nil, false, errors.New("netlink: malformed reply")
		}
		typ, mseq := binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint32(b[8:])
		if mseq == seq {
			switch typ {
			case unix.NLMSG_DONE:
				return msgs, true, nil
			case unix.NLMSG_ERROR:
				if l >= nlmsghdrLen+4 {
					if errno := int32(binary.NativeEndian.Uint32(b[nlmsghdrLen:])); errno != 0 {
						return nil, false, syscall.Errno(-errno)
					}
				}
			default:
				msgs = append(msgs, append([]byte(nil), b[nlmsghdrLen:l]...))
			}
		}
		b = b[min(align4(l), len(b)):]
	}
	return msgs, false, nil
}
