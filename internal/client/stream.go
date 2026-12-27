package client

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go/quicvarint"

	"github.com/imgk/correctip-client/internal/capsule"
)

// basicAuth is the value of an HTTP Basic Authorization header.
func basicAuth(user, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))
}

// tcpDialer returns the dialer for the stream transports: Control for
// interface binding, and TCP keepalives so that a dead path is noticed.
func (d *Dialer) tcpDialer() *net.Dialer {
	return &net.Dialer{
		Control: d.Control,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     15 * time.Second,
			Interval: 5 * time.Second,
			Count:    3,
		},
	}
}

// QueueDropper is a session that drops packets which waited too long to
// be sent (HTTP/1.1 and HTTP/2: CoDel in front of the stream, LQ); f is
// called for each.
type QueueDropper interface {
	OnQueueDrop(f func())
}

// streamSession is a session over a byte stream carrying capsules: an
// upgraded HTTP/1.1 connection or an HTTP/2 stream. Control capsules are
// handled inline by ReadPacket, so the session must be read continuously.
type streamSession struct {
	transport Transport
	r         *bufio.Reader
	cw        *capsule.Writer // combines packets into few writes

	state *configState
	rbuf  []byte
	// streamExtras is the extensions' state (ext.go); nothing in the open
	// build
	streamExtras

	closeOnce sync.Once
	closeErr  error
}

func newStreamSession(t Transport, r *bufio.Reader, w io.Writer, closer io.Closer) *streamSession {
	return &streamSession{transport: t, r: r, cw: capsule.NewWriter(w, nil, closer), state: newConfigState(), rbuf: make([]byte, 2048), streamExtras: newStreamExtras()}
}

// finish completes a dial: it waits until the session has addresses and
// routes, then hands the connection over to the session, removing the
// dial's context hook (stop) and clearing its deadline.
func (s *streamSession) finish(ctx context.Context, stop func() bool, nc net.Conn) (Session, error) {
	if err := s.waitReady(ctx); err != nil {
		s.Close()
		return nil, err
	}
	if !stop() {
		s.Close()
		return nil, ctx.Err()
	}
	nc.SetDeadline(time.Time{})
	s.finishExt(nc)
	return s, nil
}

// waitReady reads capsules until addresses and routes are known.
// Packets that arrive before that are dropped.
func (s *streamSession) waitReady(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	var drop []byte // packets before that
	for {
		select {
		case <-s.state.ready:
			return nil
		default:
		}
		if drop == nil {
			drop = make([]byte, 1<<16)
		}
		if _, _, err := s.next(drop); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("waiting for addresses and routes: %w", ctx.Err())
			}
			return fmt.Errorf("waiting for addresses and routes: %w", err)
		}
	}
}

// next reads one capsule, applying control capsules. When it read an IP
// packet (a DATAGRAM capsule), it copies the packet into b, or an
// extension rebuilds it there (decodeExt), and returns its length.
func (s *streamSession) next(b []byte) (n int, ok bool, err error) {
	typ, payload, err := capsule.Read(s.r, s.rbuf)
	if err != nil {
		return 0, false, err
	}
	if cap(payload) > cap(s.rbuf) {
		s.rbuf = payload[:cap(payload)]
	}
	switch typ {
	case capsule.TypeDatagram:
		id, k, err := quicvarint.Parse(payload)
		if err != nil {
			return 0, false, nil
		}
		if id != 0 { // an extension's packet, or not an IP packet
			n, ok := s.decodeExt(b, id, payload[k:])
			return n, ok, nil
		}
		return copy(b, payload[k:]), true, nil
	case capsule.TypeAddressAssign:
		as, err := capsule.ParseAddressAssign(payload)
		if err != nil {
			return 0, false, err
		}
		s.state.setAddresses(as)
	case capsule.TypeRouteAdvertisement:
		rs, err := capsule.ParseRouteAdvertisement(payload)
		if err != nil {
			return 0, false, err
		}
		s.state.setRoutes(rs)
	case capsule.TypeDNSAssign:
		cfg, err := capsule.ParseDNSAssign(payload)
		if err != nil {
			return 0, false, err
		}
		s.state.setDNS(cfg)
	default:
		return 0, false, s.capsuleExt(typ, payload)
	}
	return 0, false, nil
}

func (s *streamSession) Transport() Transport   { return s.transport }
func (s *streamSession) Config() Config         { return s.state.get() }
func (s *streamSession) Updates() <-chan Config { return s.state.updates }

func (s *streamSession) ReadPacket(b []byte) (int, error) {
	for {
		n, ok, err := s.next(b)
		if err != nil {
			return 0, err
		}
		if ok {
			return n, nil
		}
	}
}

// OnQueueDrop sets f to be called for each packet dropped because it
// waited too long to be sent, or the queue was full (QueueDropper).
func (s *streamSession) OnQueueDrop(f func()) { s.cw.OnDrop(f) }

// WritePacket queues the packet; the session's Writer sends queued
// packets together. An extension may send it otherwise, or return an ICMP
// error for it instead (writeExt).
func (s *streamSession) WritePacket(b []byte) ([]byte, error) {
	if icmp, done, err := s.writeExt(b); done {
		return icmp, err
	}
	return nil, s.cw.WriteDatagram(b)
}

// Close closes the connection, which ends a blocked write, then stops the
// Writer.
func (s *streamSession) Close() error {
	s.closeOnce.Do(func() {
		s.closeExt()
		s.closeErr = s.cw.Close() // closes the connection
	})
	return s.closeErr
}
