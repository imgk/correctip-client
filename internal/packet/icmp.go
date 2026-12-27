package packet

import (
	"encoding/binary"
	"net/netip"
)

const (
	// MaxICMPv4Len follows RFC 1812, Section 4.3.2.3: an ICMP error should
	// not exceed 576 bytes.
	MaxICMPv4Len = 576
	// MaxICMPv6Len follows RFC 4443, Section 2.4 (c): the error must not
	// exceed the minimum IPv6 MTU.
	MaxICMPv6Len = 1280
)

// HostUnreachable builds an ICMP "host unreachable" error from src in
// reply to the packet orig, addressed to orig's source. It returns nil if
// orig is not a packet that may trigger an ICMP error.
func HostUnreachable(orig []byte, src netip.Addr) []byte {
	origSrc, origDst, ok := Addrs(orig)
	if !ok || !mayTriggerICMPError(orig, origSrc, origDst) {
		return nil
	}
	if orig[0]>>4 == 4 {
		if !src.Is4() {
			return nil
		}
		return icmpv4Error(3, 1, src, origSrc, orig) // destination unreachable, host unreachable
	}
	if !src.Is6() {
		return nil
	}
	return icmpv6Error(1, 3, src, origSrc, orig) // destination unreachable, address unreachable
}

// TooBig builds an ICMP error from src to orig's source, saying that orig
// is larger than mtu: "fragmentation needed" for IPv4, "packet too big"
// for IPv6. It returns nil if orig is not a packet that may trigger an
// ICMP error.
func TooBig(orig []byte, src netip.Addr, mtu int) []byte {
	origSrc, origDst, ok := Addrs(orig)
	if !ok || !mayTriggerICMPError(orig, origSrc, origDst) || src.Is4() != origSrc.Is4() {
		return nil
	}
	if src.Is4() {
		msg := append([]byte{3, 4, 0, 0, 0, 0, 0, 0}, orig[:min(len(orig), MaxICMPv4Len-20-8)]...)
		binary.BigEndian.PutUint16(msg[6:], uint16(min(mtu, 0xffff)))
		return ICMPPacket(src, origSrc, msg)
	}
	msg := append([]byte{2, 0, 0, 0, 0, 0, 0, 0}, orig[:min(len(orig), MaxICMPv6Len-40-8)]...)
	binary.BigEndian.PutUint32(msg[4:], uint32(mtu))
	return ICMPPacket(src, origSrc, msg)
}

// mayTriggerICMPError reports whether an ICMP error may be sent for p
// (RFC 1122, Section 3.2.2 and RFC 4443, Section 2.4 (e)).
func mayTriggerICMPError(p []byte, src, dst netip.Addr) bool {
	if !src.IsValid() || src.IsUnspecified() || src.IsMulticast() || dst.IsMulticast() {
		return false
	}
	if src.Is4() && src == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	if p[0]>>4 == 4 {
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return false
		}
		// not for non-initial fragments
		if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
			return false
		}
		// not for ICMP errors (anything but echo request/reply etc.)
		if p[9] == 1 && len(p) > ihl && isICMPv4Error(p[ihl]) {
			return false
		}
		return true
	}
	// IPv6: not for ICMPv6 errors (types < 128). Extension headers are
	// not walked; packets with them get an error, which is allowed.
	if p[6] == 58 && len(p) > 40 && p[40] < 128 {
		return false
	}
	return true
}

func isICMPv4Error(typ byte) bool {
	switch typ {
	case 3, 4, 5, 11, 12:
		return true
	}
	return false
}

func icmpv4Error(typ, code byte, src, dst netip.Addr, orig []byte) []byte {
	quote := orig[:min(len(orig), MaxICMPv4Len-20-8)]
	return ICMPPacket(src, dst, append([]byte{typ, code, 0, 0, 0, 0, 0, 0}, quote...))
}

func icmpv6Error(typ, code byte, src, dst netip.Addr, orig []byte) []byte {
	quote := orig[:min(len(orig), MaxICMPv6Len-40-8)]
	return ICMPPacket(src, dst, append([]byte{typ, code, 0, 0, 0, 0, 0, 0}, quote...))
}

// ICMPPacket wraps msg, an ICMP message (ICMPv6 if src is IPv6), in an IP
// packet from src to dst and sets the message's checksum.
func ICMPPacket(src, dst netip.Addr, msg []byte) []byte {
	if src.Is4() {
		p := make([]byte, 20+len(msg))
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		p[8] = 64 // TTL
		p[9] = 1  // ICMP
		s, d := src.As4(), dst.As4()
		copy(p[12:16], s[:])
		copy(p[16:20], d[:])
		binary.BigEndian.PutUint16(p[10:], Checksum(p[:20], 0))
		icmp := p[20:]
		copy(icmp, msg)
		icmp[2], icmp[3] = 0, 0
		binary.BigEndian.PutUint16(icmp[2:], Checksum(icmp, 0))
		return p
	}
	p := make([]byte, 40+len(msg))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(msg)))
	p[6] = 58  // ICMPv6
	p[7] = 255 // hop limit
	s, d := src.As16(), dst.As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	icmp := p[40:]
	copy(icmp, msg)
	icmp[2], icmp[3] = 0, 0
	binary.BigEndian.PutUint16(icmp[2:], Checksum(icmp, PseudoHeaderSum(src, dst, 58, len(msg))))
	return p
}

// ICMP returns p's ICMP (or ICMPv6) message, if p carries one unfragmented
// (and, for IPv6, with no extension headers), with its addresses.
func ICMP(p []byte) (src, dst netip.Addr, msg []byte, ok bool) {
	if len(p) < 1 {
		return
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 || p[9] != 1 {
			return
		}
		ihl, total := int(p[0]&0x0f)*4, int(binary.BigEndian.Uint16(p[2:]))
		if ihl < 20 || total < ihl+8 || total > len(p) || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
			return // short, or a fragment
		}
		src, dst = netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
		return src, dst, p[ihl:total], true
	case 6:
		if len(p) < 40 || p[6] != 58 {
			return
		}
		end := 40 + int(binary.BigEndian.Uint16(p[4:]))
		if end < 48 || end > len(p) {
			return
		}
		src, dst = netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
		return src, dst, p[40:end], true
	}
	return
}

// IsICMP reports whether p is an ICMP or ICMPv6 packet (by the protocol
// right after the fixed header).
func IsICMP(p []byte) bool {
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		return p[9] == 1
	case len(p) >= 40 && p[0]>>4 == 6:
		return p[6] == 58
	}
	return false
}
