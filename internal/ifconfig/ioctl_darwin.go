//go:build darwin

package ifconfig

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Kernel structures are in host byte order, binary.LittleEndian on every
// supported Mac; addresses and ports are in network byte order.

const (
	ifNameSize       = 16  // IFNAMSIZ
	ifreqLen         = 32  // struct ifreq
	ifaliasreqLen    = 64  // struct ifaliasreq
	in6AliasreqLen   = 128 // struct in6_aliasreq
	sockaddrInLen    = 16  // struct sockaddr_in
	sockaddrIn6Len   = 28  // struct sockaddr_in6
	in6IffNodad      = 0x0020
	nd6InfiniteLife  = 0xffffffff
	siocAIFADDRIn6   = 0x8080691a // _IOW('i', 26, struct in6_aliasreq)
	ifreqFlagsOffset = 16
)

// SetMTU sets the interface MTU.
func SetMTU(ifname string, mtu int) error {
	err := withSocket(unix.AF_INET, func(fd int) error {
		req := &unix.IfreqMTU{MTU: int32(mtu)}
		copy(req.Name[:], ifname)
		return unix.IoctlSetIfreqMTU(fd, req)
	})
	if err != nil {
		return opError("set MTU", ifname, err)
	}
	return nil
}

// SetUp brings the interface up.
func SetUp(ifname string) error {
	err := withSocket(unix.AF_INET, func(fd int) error {
		req, err := ifreqName(ifname)
		if err != nil {
			return err
		}
		if err := ioctl(fd, unix.SIOCGIFFLAGS, req[:]); err != nil {
			return err
		}
		flags := binary.LittleEndian.Uint16(req[ifreqFlagsOffset:]) | unix.IFF_UP
		binary.LittleEndian.PutUint16(req[ifreqFlagsOffset:], flags)
		return ioctl(fd, unix.SIOCSIFFLAGS, req[:])
	})
	if err != nil {
		return opError("bring up", ifname, err)
	}
	return nil
}

// AddAddr adds p (address and prefix length) to the interface. On a
// point-to-point utun the IPv4 peer address is set to the address itself;
// the route for the prefix is added separately with AddRoute.
func AddAddr(ifname string, p netip.Prefix) error {
	if err := validPrefix(p); err != nil {
		return opError("add address", ifname, err)
	}
	var err error
	if p.Addr().Is4() {
		var req [ifaliasreqLen]byte
		if req, err = encodeIfaliasreq(ifname, p); err == nil {
			err = withSocket(unix.AF_INET, func(fd int) error { return ioctl(fd, unix.SIOCAIFADDR, req[:]) })
		}
	} else {
		var req [in6AliasreqLen]byte
		if req, err = encodeIn6Aliasreq(ifname, p); err == nil {
			err = withSocket(unix.AF_INET6, func(fd int) error { return ioctl(fd, siocAIFADDRIn6, req[:]) })
		}
	}
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return opError("add address "+p.String(), ifname, err)
	}
	return nil
}

// encodeIfaliasreq builds struct ifaliasreq:
//
//	char               ifra_name[16];
//	struct sockaddr_in ifra_addr;      // 16
//	struct sockaddr_in ifra_broadaddr; // 32, the peer on point-to-point links
//	struct sockaddr_in ifra_mask;      // 48
func encodeIfaliasreq(ifname string, p netip.Prefix) ([ifaliasreqLen]byte, error) {
	var b [ifaliasreqLen]byte
	if err := putName(b[:], ifname); err != nil {
		return b, err
	}
	putSockaddrIn(b[16:], p.Addr())
	putSockaddrIn(b[32:], p.Addr())
	putSockaddrIn(b[48:], prefixMask(p))
	return b, nil
}

// encodeIn6Aliasreq builds struct in6_aliasreq:
//
//	char                    ifra_name[16];
//	struct sockaddr_in6     ifra_addr;       // 16
//	struct sockaddr_in6     ifra_dstaddr;    // 44, unused
//	struct sockaddr_in6     ifra_prefixmask; // 72
//	int                     ifra_flags;      // 100
//	struct in6_addrlifetime ifra_lifetime;   // 104: expire, preferred (time_t), vltime, pltime (uint32)
func encodeIn6Aliasreq(ifname string, p netip.Prefix) ([in6AliasreqLen]byte, error) {
	var b [in6AliasreqLen]byte
	if err := putName(b[:], ifname); err != nil {
		return b, err
	}
	putSockaddrIn6(b[16:], p.Addr())
	putSockaddrIn6(b[72:], prefixMask(p))
	binary.LittleEndian.PutUint32(b[100:], in6IffNodad)
	binary.LittleEndian.PutUint32(b[120:], nd6InfiniteLife) // valid lifetime
	binary.LittleEndian.PutUint32(b[124:], nd6InfiniteLife) // preferred lifetime
	return b, nil
}

// putSockaddrIn writes struct sockaddr_in {len, family, port, addr, zero}.
func putSockaddrIn(b []byte, a netip.Addr) {
	b[0] = sockaddrInLen
	b[1] = unix.AF_INET
	a4 := a.As4()
	copy(b[4:8], a4[:])
}

// putSockaddrIn6 writes struct sockaddr_in6 {len, family, port, flowinfo,
// addr, scope_id}.
func putSockaddrIn6(b []byte, a netip.Addr) {
	b[0] = sockaddrIn6Len
	b[1] = unix.AF_INET6
	a16 := a.As16()
	copy(b[8:24], a16[:])
}

// prefixMask returns the netmask of p as an address.
func prefixMask(p netip.Prefix) netip.Addr {
	b := make([]byte, p.Addr().BitLen()/8)
	for i := range p.Bits() {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func putName(b []byte, ifname string) error {
	if len(ifname) == 0 || len(ifname) >= ifNameSize {
		return errors.New("invalid interface name")
	}
	copy(b[:ifNameSize], ifname)
	return nil
}

func ifreqName(ifname string) ([ifreqLen]byte, error) {
	var b [ifreqLen]byte
	return b, putName(b[:], ifname)
}

func withSocket(family int, f func(fd int) error) error {
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return f(fd)
}

func ioctl(fd int, req uint, arg []byte) error {
	//lint:ignore SA1019 x/sys/unix exports no ioctl with a raw buffer on darwin; its Syscall goes through libSystem
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(&arg[0])))
	if e != 0 {
		return e
	}
	return nil
}
