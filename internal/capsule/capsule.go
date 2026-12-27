// Package capsule carries CONNECT-IP over an HTTP/1.1 or HTTP/2 byte
// stream: the capsule protocol of RFC 9297 with IP packets in DATAGRAM
// capsules, and the RFC 9484 / draft-ietf-masque-connect-ip-dns control
// capsules. Over HTTP/3, connect-ip-go does this instead.
//
// The control capsule encoders are adapted from connect-ip-go
// (github.com/quic-go/connect-ip-go, MIT licence, Copyright 2024 Marten
// Seemann; see LICENSE.connect-ip-go), so both transports send identical
// bytes.
package capsule

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// Capsule types.
const (
	TypeDatagram           uint64 = 0x00 // RFC 9297
	TypeAddressAssign      uint64 = 0x01 // RFC 9484
	TypeAddressRequest     uint64 = 0x02
	TypeRouteAdvertisement uint64 = 0x03
	TypeDNSAssign          uint64 = 0x1ace79ec // draft-ietf-masque-connect-ip-dns-06
	TypePREF64             uint64 = 0x274c0fbc // connect-ip-go's PREF64
)

// Builtin reports whether typ is a type this package or connect-ip-go
// processes itself: it cannot be an extension capsule.
func Builtin(typ uint64) bool {
	switch typ {
	case TypeDatagram, TypeAddressAssign, TypeAddressRequest, TypeRouteAdvertisement, TypeDNSAssign, TypePREF64:
		return true
	}
	return false
}

// MaxLen bounds the payload of a capsule read from a peer: one IP packet
// with its context ID, or a control capsule. Larger capsules end the
// stream.
const MaxLen = 1<<16 + 64

// ErrTooLarge is returned by Read for a capsule longer than MaxLen.
var ErrTooLarge = errors.New("capsule: too large")

// Read reads one capsule. The payload is valid until the next Read.
func Read(r *bufio.Reader, buf []byte) (typ uint64, payload []byte, err error) {
	typ, err = quicvarint.Read(r)
	if err != nil {
		return 0, nil, err
	}
	n, err := quicvarint.Read(r)
	if err != nil {
		return 0, nil, unexpectedEOF(err)
	}
	if n > MaxLen {
		return 0, nil, fmt.Errorf("%w: type %#x, %d bytes", ErrTooLarge, typ, n)
	}
	if uint64(cap(buf)) < n {
		buf = make([]byte, n)
	}
	payload = buf[:n]
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, unexpectedEOF(err)
	}
	return typ, payload, nil
}

func unexpectedEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// AppendDatagram appends a DATAGRAM capsule carrying an IP packet with
// context ID 0.
func AppendDatagram(b, packet []byte) []byte {
	b = quicvarint.Append(b, TypeDatagram)
	b = quicvarint.Append(b, uint64(1+len(packet)))
	b = append(b, 0) // context ID 0
	return append(b, packet...)
}

// AppendDatagramPayload appends a DATAGRAM capsule whose payload, its
// context ID first, is given whole (an extension's packets, such as
// compressed ones).
func AppendDatagramPayload(b, payload []byte) []byte {
	b = quicvarint.Append(b, TypeDatagram)
	b = quicvarint.Append(b, uint64(len(payload)))
	return append(b, payload...)
}

// AppendAddressAssign appends an ADDRESS_ASSIGN capsule assigning
// prefixes, each with request ID 0 (unsolicited).
func AppendAddressAssign(b []byte, prefixes []netip.Prefix) []byte {
	total := 0
	for _, p := range prefixes {
		total += quicvarint.Len(0) + 1 + p.Addr().BitLen()/8 + 1
	}
	b = quicvarint.Append(b, TypeAddressAssign)
	b = quicvarint.Append(b, uint64(total))
	for _, p := range prefixes {
		b = quicvarint.Append(b, 0) // request ID
		b = append(b, ipVersion(p.Addr()))
		b = append(b, p.Addr().AsSlice()...)
		b = append(b, byte(p.Bits()))
	}
	return b
}

// AppendRouteAdvertisement appends a ROUTE_ADVERTISEMENT capsule.
func AppendRouteAdvertisement(b []byte, routes []connectip.IPRoute) []byte {
	total := 0
	for _, r := range routes {
		total += 1 + r.StartIP.BitLen()/8 + r.EndIP.BitLen()/8 + 1
	}
	b = quicvarint.Append(b, TypeRouteAdvertisement)
	b = quicvarint.Append(b, uint64(total))
	for _, r := range routes {
		b = append(b, ipVersion(r.StartIP))
		b = append(b, r.StartIP.AsSlice()...)
		b = append(b, r.EndIP.AsSlice()...)
		b = append(b, r.IPProtocol)
	}
	return b
}

// AppendDNSAssign appends a DNS_ASSIGN capsule.
func AppendDNSAssign(b []byte, configs []connectip.DNSConfiguration) []byte {
	payload := make([]byte, 0, 256)
	for _, cfg := range configs {
		payload = quicvarint.Append(payload, uint64(len(cfg.Nameservers)))
		for _, ns := range cfg.Nameservers {
			payload = binary.BigEndian.AppendUint16(payload, ns.ServicePriority)
			payload = quicvarint.Append(payload, uint64(len(ns.IPv4Addresses)))
			for _, a := range ns.IPv4Addresses {
				payload = append(payload, a.AsSlice()...)
			}
			payload = quicvarint.Append(payload, uint64(len(ns.IPv6Addresses)))
			for _, a := range ns.IPv6Addresses {
				payload = append(payload, a.AsSlice()...)
			}
			payload = appendDomain(payload, ns.AuthenticationDomainName)
			keys := slices.Sorted(maps.Keys(ns.ServiceParameters))
			l := 0
			for _, k := range keys {
				l += 4 + len(ns.ServiceParameters[k])
			}
			payload = quicvarint.Append(payload, uint64(l))
			for _, k := range keys {
				v := ns.ServiceParameters[k]
				payload = binary.BigEndian.AppendUint16(payload, uint16(k))
				payload = binary.BigEndian.AppendUint16(payload, uint16(len(v)))
				payload = append(payload, v...)
			}
		}
		payload = quicvarint.Append(payload, uint64(len(cfg.InternalDomains)))
		for _, d := range cfg.InternalDomains {
			payload = appendDomain(payload, d)
		}
		payload = quicvarint.Append(payload, uint64(len(cfg.SearchDomains)))
		for _, d := range cfg.SearchDomains {
			payload = appendDomain(payload, d)
		}
	}
	b = quicvarint.Append(b, TypeDNSAssign)
	b = quicvarint.Append(b, uint64(len(payload)))
	return append(b, payload...)
}

func appendDomain(b []byte, domain string) []byte {
	b = quicvarint.Append(b, uint64(len(domain)))
	return append(b, domain...)
}

func ipVersion(a netip.Addr) byte {
	if a.Is4() {
		return 4
	}
	return 6
}
