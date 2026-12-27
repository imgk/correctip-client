package capsule

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/dns/dnsmessage"
)

// ErrMalformed is returned for a control capsule that cannot be parsed.
var ErrMalformed = errors.New("capsule: malformed")

// decoder reads the fields of a capsule payload; the first error sticks.
type decoder struct {
	b   []byte
	err error
}

func (d *decoder) fail(what string) {
	if d.err == nil {
		d.err = fmt.Errorf("%w: %s", ErrMalformed, what)
	}
}

func (d *decoder) varint(what string) uint64 {
	if d.err != nil {
		return 0
	}
	v, n, err := quicvarint.Parse(d.b)
	if err != nil {
		d.fail(what)
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *decoder) bytes(n uint64, what string) []byte {
	if d.err != nil {
		return nil
	}
	if uint64(len(d.b)) < n {
		d.fail(what)
		return nil
	}
	v := d.b[:n]
	d.b = d.b[n:]
	return v
}

func (d *decoder) byte(what string) byte {
	if v := d.bytes(1, what); v != nil {
		return v[0]
	}
	return 0
}

func (d *decoder) uint16(what string) uint16 {
	if v := d.bytes(2, what); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}

// addr reads an address of the given IP version (4 or 6).
func (d *decoder) addr(version byte, what string) netip.Addr {
	var n uint64
	switch version {
	case 4:
		n = 4
	case 6:
		n = 16
	default:
		d.fail(what + ": IP version")
		return netip.Addr{}
	}
	a, _ := netip.AddrFromSlice(d.bytes(n, what))
	return a
}

// count reads an element count, bounded by the remaining bytes so that a
// hostile count cannot make the caller allocate much.
func (d *decoder) count(what string) int {
	n := d.varint(what)
	if n > uint64(len(d.b)) {
		d.fail(what)
		return 0
	}
	return int(n)
}

func (d *decoder) domain(what string) string {
	return string(d.bytes(d.varint(what), what))
}

// ParseAddressAssign parses an ADDRESS_ASSIGN payload.
func ParseAddressAssign(payload []byte) ([]connectip.AssignedAddress, error) {
	d := &decoder{b: payload}
	var out []connectip.AssignedAddress
	for len(d.b) > 0 && d.err == nil {
		id := d.varint("request ID")
		a := d.addr(d.byte("IP version"), "address")
		bits := int(d.byte("prefix length"))
		if d.err != nil {
			break
		}
		p := netip.PrefixFrom(a, bits)
		if !p.IsValid() || p.Masked() != p {
			d.fail("prefix " + p.String())
			break
		}
		out = append(out, connectip.AssignedAddress{RequestID: connectip.AddressRequestID(id), IPPrefix: p})
	}
	return out, d.err
}

// ParseRouteAdvertisement parses a ROUTE_ADVERTISEMENT payload.
func ParseRouteAdvertisement(payload []byte) ([]connectip.IPRoute, error) {
	d := &decoder{b: payload}
	var out []connectip.IPRoute
	for len(d.b) > 0 && d.err == nil {
		v := d.byte("IP version")
		start := d.addr(v, "start address")
		end := d.addr(v, "end address")
		proto := d.byte("IP protocol")
		if d.err != nil {
			break
		}
		if end.Less(start) {
			d.fail(fmt.Sprintf("range %s-%s", start, end))
			break
		}
		out = append(out, connectip.IPRoute{StartIP: start, EndIP: end, IPProtocol: proto})
	}
	return out, d.err
}

// ParseDNSAssign parses a DNS_ASSIGN payload.
func ParseDNSAssign(payload []byte) ([]connectip.DNSConfiguration, error) {
	d := &decoder{b: payload}
	var out []connectip.DNSConfiguration
	for len(d.b) > 0 && d.err == nil {
		var cfg connectip.DNSConfiguration
		for range d.count("nameserver count") {
			var ns connectip.DNSNameserver
			ns.ServicePriority = d.uint16("service priority")
			for range d.count("IPv4 address count") {
				ns.IPv4Addresses = append(ns.IPv4Addresses, d.addr(4, "IPv4 address"))
			}
			for range d.count("IPv6 address count") {
				ns.IPv6Addresses = append(ns.IPv6Addresses, d.addr(6, "IPv6 address"))
			}
			ns.AuthenticationDomainName = d.domain("authentication domain name")
			params := &decoder{b: d.bytes(d.varint("service parameters length"), "service parameters")}
			for len(params.b) > 0 && params.err == nil {
				key := dnsmessage.SVCParamKey(params.uint16("parameter key"))
				val := params.bytes(uint64(params.uint16("parameter length")), "parameter value")
				if params.err == nil {
					if ns.ServiceParameters == nil {
						ns.ServiceParameters = map[dnsmessage.SVCParamKey][]byte{}
					}
					ns.ServiceParameters[key] = append([]byte{}, val...)
				}
			}
			if params.err != nil {
				d.fail("service parameters")
			}
			cfg.Nameservers = append(cfg.Nameservers, ns)
		}
		for range d.count("internal domain count") {
			cfg.InternalDomains = append(cfg.InternalDomains, d.domain("internal domain"))
		}
		for range d.count("search domain count") {
			cfg.SearchDomains = append(cfg.SearchDomains, d.domain("search domain"))
		}
		out = append(out, cfg)
	}
	if d.err != nil {
		return nil, d.err
	}
	return out, nil
}
