package capsule

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/imgk/correctip-client/internal/packet"
)

// Conn is the server side of a CONNECT-IP session over an HTTP/1.1 or
// HTTP/2 stream. It implements netdev.Conn with the same checks connect-ip-go
// applies over HTTP/3:
//   - a packet from the client must come from an address assigned to it and
//     go to a destination inside the advertised routes,
//   - a packet to the client must go to an address assigned to it; its TTL
//     or hop limit is decremented, and it is dropped at 1.
//
// Packets that fail a check are dropped silently.
type Conn struct {
	r  *bufio.Reader
	cw *Writer // combines capsules into few writes; closes the connection

	// What the client was assigned and told, for the packet checks:
	// replaced as a whole (under mu) by the rare control capsules, read
	// without a lock for every packet.
	mu   sync.Mutex
	peer atomic.Pointer[peerState]

	closeOnce sync.Once
	closed    chan struct{}

	rbuf []byte // capsule payload buffer, used by ReadPacket only

	// extension capsules: the types accepted (under mu), and those
	// received, waiting for ReceiveCapsule, as connect-ip-go's fork does
	// over HTTP/3
	accepted map[uint64]bool
	custom   chan connectip.Capsule

	// ext is what the extensions keep per session (connext.go); nothing
	// in the open build (open.go)
	ext connExt
}

// NewConn returns a Conn reading capsules from r and writing them to w
// through a Writer, calling flush (if not nil) after each write. Close
// closes c, which must also make a write blocked on w return.
func NewConn(r *bufio.Reader, w io.Writer, flush func() error, c io.Closer) *Conn {
	return &Conn{r: r, cw: NewWriter(w, flush, c), closed: make(chan struct{}), rbuf: make([]byte, 2048),
		custom: make(chan connectip.Capsule, maxQueuedCapsules)}
}

// ReadPacket returns the next IP packet from the client. Control capsules
// and capsule types it does not know are skipped. An error ends the
// session.
func (c *Conn) ReadPacket(b []byte) (int, error) {
	for {
		typ, payload, err := Read(c.r, c.rbuf)
		if err != nil {
			if c.isClosed() {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		if cap(payload) > cap(c.rbuf) {
			c.rbuf = payload[:cap(payload)] // keep the larger buffer
		}
		if handled, err := c.ext.capsule(typ, payload); err != nil {
			return 0, err
		} else if handled {
			continue
		}
		if typ != TypeDatagram {
			if !Builtin(typ) && c.accepts(typ) {
				if len(payload) > connectip.MaxCapsulePayload {
					return 0, fmt.Errorf("capsule: extension capsule of type %#x: %d bytes, more than %d", typ, len(payload), connectip.MaxCapsulePayload)
				}
				select {
				case c.custom <- connectip.Capsule{Type: http3.CapsuleType(typ), Payload: slices.Clone(payload)}:
				default:
					return 0, errors.New("capsule: extension capsule queue full")
				}
			}
			continue
		}
		ctxID, n, err := quicvarint.Parse(payload)
		if err != nil {
			continue
		}
		if ctxID != 0 { // an extension's packet, or not an IP packet
			m, ok := c.ext.decode(b, ctxID, payload[n:])
			if !ok || !c.acceptFromClient(b[:m]) {
				continue
			}
			return m, nil
		}
		pkt := payload[n:]
		if !c.acceptFromClient(pkt) {
			continue
		}
		return copy(b, pkt), nil
	}
}

// acceptFromClient checks a packet's source and destination.
func (c *Conn) acceptFromClient(pkt []byte) bool {
	src, dst, ok := packet.Addrs(pkt)
	if !ok {
		return false
	}
	p := c.peerState()
	return packet.InPrefixes(src, p.assigned) && inRoutes(dst, p.routes)
}

// WritePacket sends an IP packet to the client. It modifies b (TTL / hop
// limit). An extension may send it otherwise, or return an ICMP error
// for it instead (connext.go).
func (c *Conn) WritePacket(b []byte) ([]byte, error) {
	if c.isClosed() {
		return nil, net.ErrClosed
	}
	if !c.toClient(b) {
		return nil, nil
	}
	if icmp, done, err := c.writeExt(b, 0); done {
		return icmp, err
	}
	return nil, c.cw.WriteDatagram(b)
}

// toClient checks a packet to the client, its destination one of the
// client's addresses, and decrements its TTL or hop limit; false: drop it.
func (c *Conn) toClient(b []byte) bool {
	_, dst, ok := packet.Addrs(b)
	if !ok {
		return false
	}
	return packet.InPrefixes(dst, c.peerState().assigned) && decrementHops(b)
}

// decrementHops decrements the IPv4 TTL (updating the header checksum) or
// the IPv6 hop limit. It reports false if the packet must be dropped.
func decrementHops(b []byte) bool {
	switch b[0] >> 4 {
	case 4:
		hdrLen := int(b[0]&0x0f) * 4
		if hdrLen < 20 || len(b) < hdrLen || b[8] <= 1 {
			return false
		}
		// RFC 1624: HC' = ~(~HC + ~m + m'), m the TTL/protocol word
		old := binary.BigEndian.Uint16(b[8:10])
		b[8]--
		sum := uint32(^binary.BigEndian.Uint16(b[10:12])) + uint32(^old) + uint32(binary.BigEndian.Uint16(b[8:10]))
		for sum > 0xffff {
			sum = sum&0xffff + sum>>16
		}
		binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	case 6:
		if b[7] <= 1 {
			return false
		}
		b[7]--
	default:
		return false
	}
	return true
}

// AssignAddresses sends ADDRESS_ASSIGN and remembers the client's
// addresses for the packet checks.
func (c *Conn) AssignAddresses(prefixes []netip.Prefix) error {
	c.updatePeer(func(p *peerState) { p.assigned = slices.Clone(prefixes) })
	return c.write(AppendAddressAssign(nil, prefixes))
}

// AdvertiseRoute sends ROUTE_ADVERTISEMENT and remembers the routes for
// the packet checks.
func (c *Conn) AdvertiseRoute(routes []connectip.IPRoute) error {
	c.updatePeer(func(p *peerState) { p.routes = slices.Clone(routes) })
	return c.write(AppendRouteAdvertisement(nil, routes))
}

// SendDNSConfiguration sends DNS_ASSIGN.
func (c *Conn) SendDNSConfiguration(configs []connectip.DNSConfiguration) error {
	return c.write(AppendDNSAssign(nil, configs))
}

func (c *Conn) write(capsule []byte) error {
	if c.isClosed() {
		return net.ErrClosed
	}
	return c.cw.Write(capsule)
}

// Close ends the session; a pending ReadPacket returns.
// Dropped returns how many packets the Conn dropped because they waited
// too long to be written, or its queue was full (Writer).
func (c *Conn) Dropped() uint64 { return c.cw.Dropped() }

func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closed)
		err = c.cw.Close()
	})
	return err
}

func (c *Conn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// peerState is what the client was assigned and the routes it was given.
type peerState struct {
	assigned []netip.Prefix
	routes   []connectip.IPRoute
}

var noPeerState peerState

func (c *Conn) peerState() *peerState {
	if p := c.peer.Load(); p != nil {
		return p
	}
	return &noPeerState
}

// updatePeer replaces the peer state with a changed copy.
func (c *Conn) updatePeer(change func(*peerState)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := *c.peerState()
	change(&p)
	c.peer.Store(&p)
}

func inRoutes(a netip.Addr, routes []connectip.IPRoute) bool {
	for _, r := range routes {
		if r.StartIP.Is4() == a.Is4() && r.StartIP.Compare(a) <= 0 && a.Compare(r.EndIP) <= 0 {
			return true
		}
	}
	return false
}

// maxQueuedCapsules bounds the extension capsules waiting for
// ReceiveCapsule; more end the session (as connect-ip-go's).
const maxQueuedCapsules = 128

// AcceptCapsules makes ReadPacket keep received capsules of these types
// for ReceiveCapsule instead of skipping them; capsules that arrived
// before are skipped. Built-in types cannot be accepted.
func (c *Conn) AcceptCapsules(types ...http3.CapsuleType) error {
	for _, t := range types {
		if Builtin(uint64(t)) {
			return fmt.Errorf("capsule: type %#x is built in", uint64(t))
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.accepted == nil {
		c.accepted = map[uint64]bool{}
	}
	for _, t := range types {
		c.accepted[uint64(t)] = true
	}
	return nil
}

func (c *Conn) accepts(typ uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.accepted[typ]
}

// SendCapsule sends an extension capsule: not a built-in type, a payload
// of at most connectip.MaxCapsulePayload bytes.
func (c *Conn) SendCapsule(capsule connectip.Capsule) error {
	if Builtin(uint64(capsule.Type)) {
		return fmt.Errorf("capsule: type %#x is built in", uint64(capsule.Type))
	}
	if len(capsule.Payload) > connectip.MaxCapsulePayload {
		return fmt.Errorf("capsule: payload of %d bytes, more than %d", len(capsule.Payload), connectip.MaxCapsulePayload)
	}
	b := quicvarint.Append(nil, uint64(capsule.Type))
	b = quicvarint.Append(b, uint64(len(capsule.Payload)))
	return c.write(append(b, capsule.Payload...))
}

// ReceiveCapsule waits for the next extension capsule of an accepted type.
// ReadPacket must be running (the session's reader): it reads them.
// Capsules that arrived before the session ended are delivered first.
func (c *Conn) ReceiveCapsule(ctx context.Context) (connectip.Capsule, error) {
	select {
	case <-ctx.Done():
		return connectip.Capsule{}, ctx.Err()
	case capsule := <-c.custom:
		return capsule, nil
	case <-c.closed:
		select {
		case capsule := <-c.custom:
			return capsule, nil
		default:
			return connectip.Capsule{}, net.ErrClosed
		}
	}
}
