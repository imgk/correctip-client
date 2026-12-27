package packet

import "encoding/binary"

// TCP flags and options used by ClampMSS.
const (
	protoTCP   = 6
	tcpFlagSYN = 0x02
	tcpOptEnd  = 0
	tcpOptNOP  = 1
	tcpOptMSS  = 2
)

// HTTP3SafePacketSize is the largest IP packet that CONNECT-IP over
// HTTP/3 can carry before QUIC path MTU discovery has raised the packet
// size. Caddy's QUIC server starts with 1200-byte packets: quic-go then
// allows datagrams of 1200 - 1 (type) - 20 (connection ID) - 16 (AEAD tag)
// - 3 (DATAGRAM frame header) = 1160 bytes, of which connect-ip-go uses up
// to 3 for the stream and context IDs. Larger packets are refused with an
// ICMP "packet too big" that names 1280, which does not help the sender.
const HTTP3SafePacketSize = 1157

// ClampMSS lowers the maximum segment size option of a TCP SYN or SYN-ACK
// so that full segments fit IP packets of maxPacket bytes (minus 40 bytes
// of headers for IPv4, 60 for IPv6), updating the TCP checksum. It reports whether it changed
// the packet. Other packets, fragments, IPv6 packets with extension
// headers before TCP, and SYNs without an MSS option are left alone.
//
// The MSS a host announces bounds the segments its peer sends it, so
// clamping both directions' SYNs keeps every segment of the connection
// within a path that carries less than the interface MTU.
func ClampMSS(p []byte, maxPacket int) bool {
	var tcp []byte
	var mss uint16
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		ihl := int(p[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(p[2:]))
		// not TCP, or a fragment (offset or more-fragments set)
		if p[9] != protoTCP || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 || ihl < 20 || total > len(p) || total < ihl {
			return false
		}
		tcp = p[ihl:total]
		mss = uint16(maxPacket - 40)
	case len(p) >= 40 && p[0]>>4 == 6:
		end := 40 + int(binary.BigEndian.Uint16(p[4:]))
		if p[6] != protoTCP || end > len(p) {
			return false
		}
		tcp = p[40:end]
		mss = uint16(maxPacket - 60)
	default:
		return false
	}
	if len(tcp) < 20 || tcp[13]&tcpFlagSYN == 0 {
		return false
	}
	doff := int(tcp[12]>>4) * 4
	if doff < 20 || doff > len(tcp) {
		return false
	}
	for opts := tcp[20:doff]; len(opts) > 0; {
		switch opts[0] {
		case tcpOptEnd:
			return false
		case tcpOptNOP:
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 || int(opts[1]) < 2 || int(opts[1]) > len(opts) {
			return false // malformed
		}
		if opts[0] == tcpOptMSS && opts[1] == 4 {
			old := binary.BigEndian.Uint16(opts[2:])
			if old <= mss {
				return false
			}
			binary.BigEndian.PutUint16(opts[2:], mss)
			// RFC 1624: HC' = ~(~HC + ~m + m')
			sum := uint32(^binary.BigEndian.Uint16(tcp[16:])) + uint32(^old) + uint32(mss)
			for sum > 0xffff {
				sum = sum&0xffff + sum>>16
			}
			binary.BigEndian.PutUint16(tcp[16:], ^uint16(sum))
			return true
		}
		opts = opts[opts[1]:]
	}
	return false
}
