package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/imgk/correctip-client/internal/sockopt"
)

// Connecting is split from requesting: a connection (QUIC, or TCP with
// TLS) is set up first, then the CONNECT-IP request is sent on it. Auto
// races the connections, not the requests, so that only the winning
// connection ever logs in: two requests would make the server replace
// one session by the other.

const (
	defaultH3Timeout = 3 * time.Second
	defaultTCPDelay  = 300 * time.Millisecond
)

// quicConn is an established QUIC connection and the socket it owns.
type quicConn struct {
	conn *quic.Conn
	v4   bool // the session's family

	mu  sync.Mutex
	qtr *quic.Transport // the socket's (under mu: a move changes them)
	pc  net.PacketConn
	// the transports and sockets the connection moved from (Migrate): kept
	// until it closes, since closing a transport closes its connections
	retired []io.Closer
	control Control // the session's
	// quicExtras is the extensions' state (ext.go); nothing in the open
	// build
	quicExtras
}

func (q *quicConn) close() {
	q.conn.CloseWithError(0, "")
	q.mu.Lock()
	defer q.mu.Unlock()
	q.qtr.Close()
	q.pc.Close()
	for _, c := range q.retired {
		c.Close()
	}
	q.closeExtLocked()
}

// Migrator is a session that can move to the device's new network: an
// HTTP/3 session.
type Migrator interface {
	// Migrate moves the session's QUIC connection to a new UDP socket
	// bound by ctl: a new path, probed (with a fresh connection ID, so that
	// the two networks are not linked by it) and switched to within ctx.
	// Its streams and datagrams go on. On an error the session is as it
	// was, or lost.
	Migrate(ctx context.Context, ctl Control) error
}

var _ Migrator = (*h3Session)(nil)

func (s *h3Session) Migrate(ctx context.Context, ctl Control) error { return s.qc.migrate(ctx, ctl) }

func (q *quicConn) migrate(ctx context.Context, ctl Control) error {
	network := "udp4"
	if !q.v4 {
		network = "udp6"
	}
	lc := net.ListenConfig{Control: ctl}
	pc, err := lc.ListenPacket(ctx, network, ":0")
	if err != nil {
		return err
	}
	q.mu.Lock()
	old := q.pc
	q.mu.Unlock()
	npc := movedSocket(old, pc)
	tr := &quic.Transport{Conn: npc}
	path, err := q.conn.AddPath(tr)
	if err == nil {
		if err = path.Probe(ctx); err == nil {
			err = path.Switch()
		}
	}
	if err != nil {
		tr.Close()
		pc.Close()
		return fmt.Errorf("client: moving the session: %w", err)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.retired = append(q.retired, q.qtr, q.pc)
	q.qtr, q.pc, q.control = tr, npc, ctl
	q.movedExtLocked()
	return nil
}

// InitialPacketSize is the size of the client's first QUIC packets: what
// any path that carries IPv6 carries (1280 - 40 - 8), so that a path with a
// small MTU (a client behind another VPN) does not refuse them; path MTU
// discovery raises it where the path allows.
const InitialPacketSize = 1232

// quicConfig is the QUIC configuration of the client.
func quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:   true,
		InitialPacketSize: InitialPacketSize,
		KeepAlivePeriod:   10 * time.Second,
		MaxIdleTimeout:    30 * time.Second,
	}
}

// connectQUIC sets up a QUIC connection over our own UDP socket, so that
// Control (interface binding) applies. ctx bounds the handshake only.
func (d *Dialer) connectQUIC(ctx context.Context, host string) (*quicConn, error) {
	lc := net.ListenConfig{Control: d.Control}
	pc, err := lc.ListenPacket(ctx, d.network("udp"), ":0")
	if err != nil {
		return nil, err
	}
	pc = sessionSocket(pc, d.Addr)
	qtr := &quic.Transport{Conn: pc}
	conn, err := qtr.Dial(ctx, net.UDPAddrFromAddrPort(d.Addr), d.tlsConfig(host, true, http3.NextProtoH3), quicConfig())
	if err != nil {
		qtr.Close()
		pc.Close()
		return nil, err
	}
	return &quicConn{conn: conn, qtr: qtr, pc: pc, control: d.Control, v4: d.Addr.Addr().Unmap().Is4()}, nil
}

// connectTLS sets up a TCP connection with TLS offering alpns. ctx bounds
// the connection and the handshake only.
func (d *Dialer) connectTLS(ctx context.Context, host string, alpns ...string) (*tls.Conn, error) {
	nc, err := d.tcpDialer().DialContext(ctx, d.network("tcp"), d.Addr.String())
	if err != nil {
		return nil, err
	}
	sockopt.LimitUnsent(nc)
	tc := tls.Client(nc, d.tlsConfig(host, false, alpns...))
	if err := tc.HandshakeContext(ctx); err != nil {
		nc.Close()
		return nil, err
	}
	return tc, nil
}

// tlsConfig returns the TLS configuration for host with the given ALPNs
// and a session cache kept across connections (one for QUIC, one for TCP),
// unless the base configuration has its own.
func (d *Dialer) tlsConfig(host string, forQUIC bool, alpns ...string) *tls.Config {
	var c *tls.Config
	if d.TLSConfig != nil {
		c = d.TLSConfig.Clone()
	} else {
		c = &tls.Config{}
	}
	if c.ServerName == "" {
		u := url.URL{Host: host}
		c.ServerName = u.Hostname()
	}
	c.NextProtos = alpns
	if c.ClientSessionCache == nil {
		d.cacheOnce.Do(func() {
			d.quicCache = tls.NewLRUClientSessionCache(8)
			d.tcpCache = tls.NewLRUClientSessionCache(8)
		})
		c.ClientSessionCache = d.tcpCache
		if forQUIC {
			c.ClientSessionCache = d.quicCache
		}
	}
	if forQUIC {
		c.ClientSessionCache = copyingCache{c.ClientSessionCache}
	}
	return c
}

// copyingCache hands every connection its own copy of a cached session.
// quic-go writes into the state of the session it resumes (the early data
// flag); with a shared entry, two connections resuming it at once (the
// loser of an auto race and the next attempt) raced on it.
type copyingCache struct{ tls.ClientSessionCache }

// Get returns a copy of the cached session; a session that cannot be
// copied is not resumed.
func (c copyingCache) Get(key string) (*tls.ClientSessionState, bool) {
	cs, ok := c.ClientSessionCache.Get(key)
	if !ok || cs == nil {
		return cs, ok
	}
	ticket, st, err := cs.ResumptionState()
	if err != nil || st == nil {
		return nil, false
	}
	b, err := st.Bytes()
	if err != nil {
		return nil, false
	}
	cp, err := tls.ParseSessionState(b)
	if err != nil {
		return nil, false
	}
	n, err := tls.NewResumptionState(ticket, cp)
	if err != nil {
		return nil, false
	}
	return n, true
}

// dialAuto races a QUIC connection against a TCP one (started after
// TCPDelay, or at once if QUIC fails), sends the request on whichever
// connects first, and falls back to the other transports if the request
// fails for a reason other than the server's refusal.
func (d *Dialer) dialAuto(ctx context.Context, host string) (Session, error) {
	conn, errs := d.race(ctx, host)
	if conn == nil {
		return nil, errors.Join(errs...)
	}
	var tc *tls.Conn
	switch c := conn.(type) {
	case *quicConn:
		s, err := d.requestH3(ctx, host, c, "")
		if done(ctx, err) {
			return s, err
		}
		errs = append(errs, fmt.Errorf("h3: %w", err))
		if tc, err = d.connectTLS(ctx, host, "h2", "http/1.1"); err != nil {
			return nil, errors.Join(append(errs, fmt.Errorf("tcp: %w", err))...)
		}
	case *tls.Conn:
		tc = c
	}
	return d.requestTCP(ctx, host, tc, "", errs)
}

// With is a Dialer of the same tunnel for one of its URLs and one of that
// server's addresses (the URLs' addresses are raced): the same
// credentials, TLS, transport and timings, and the same TLS session caches
// (their entries are by server name).
func (d *Dialer) With(server string, addr netip.AddrPort, ctl Control) *Dialer {
	d.cacheOnce.Do(func() {
		d.quicCache = tls.NewLRUClientSessionCache(8)
		d.tcpCache = tls.NewLRUClientSessionCache(8)
	})
	w := &Dialer{Server: server, Addr: addr, Client: d.Client, Password: d.Password, TLSConfig: d.TLSConfig,
		Control: ctl, Transport: d.Transport, H3Timeout: d.H3Timeout, TCPDelay: d.TCPDelay, DialerExt: d.DialerExt,
		quicCache: d.quicCache, tcpCache: d.tcpCache}
	w.cacheOnce.Do(func() {}) // the caches are d's
	return w
}

// done reports whether a request result ends Auto: success, the server's
// refusal or redirect (another transport gets the same answer), or ctx
// ending.
func done(ctx context.Context, err error) bool {
	var moved *MovedError
	return err == nil || errors.Is(err, ErrNotVPN) || errors.As(err, &moved) || answeredExt(err) || ctx.Err() != nil
}

// requestTCP sends the request with the protocol the server chose. If
// HTTP/2 lacks extended CONNECT, it falls back to HTTP/1.1 on a new
// connection.
func (d *Dialer) requestTCP(ctx context.Context, host string, tc *tls.Conn, join string, errs []error) (Session, error) {
	if tc.ConnectionState().NegotiatedProtocol == "h2" {
		s, err := d.requestH2(ctx, host, tc, join)
		if done(ctx, err) {
			return s, err
		}
		errs = append(errs, fmt.Errorf("h2: %w", err))
		if tc, err = d.connectTLS(ctx, host, "http/1.1"); err != nil {
			return nil, errors.Join(append(errs, fmt.Errorf("tcp: %w", err))...)
		}
	}
	s, err := d.requestH1(ctx, host, tc, join)
	if err != nil && !done(ctx, err) {
		return nil, errors.Join(append(errs, fmt.Errorf("h1: %w", err))...)
	}
	return s, err
}

// race returns the first connection to complete: a *quicConn or a
// *tls.Conn. The other attempt is cancelled, and closed should it still
// complete.
func (d *Dialer) race(ctx context.Context, host string) (any, []error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	h3Timeout, tcpDelay := d.H3Timeout, d.TCPDelay
	if h3Timeout == 0 {
		h3Timeout = defaultH3Timeout
	}
	if tcpDelay == 0 {
		tcpDelay = defaultTCPDelay
	}

	type result struct {
		conn any
		err  error
		what string
	}
	results := make(chan result, 2)
	go func() {
		qctx, qcancel := context.WithTimeout(ctx, h3Timeout)
		defer qcancel()
		if c, err := d.connectQUIC(qctx, host); err != nil {
			results <- result{err: err, what: "h3"}
		} else {
			results <- result{conn: c, what: "h3"}
		}
	}()
	pending, tcpStarted := 1, false
	startTCP := func() {
		if tcpStarted {
			return
		}
		tcpStarted = true
		pending++
		go func() {
			if c, err := d.connectTLS(ctx, host, "h2", "http/1.1"); err != nil {
				results <- result{err: err, what: "tcp"}
			} else {
				results <- result{conn: c, what: "tcp"}
			}
		}()
	}
	timer := time.NewTimer(tcpDelay)
	defer timer.Stop()

	var errs []error
	for pending > 0 {
		select {
		case <-timer.C:
			startTCP()
		case r := <-results:
			pending--
			if r.err == nil {
				// close the loser if it connects before it sees the
				// cancellation
				go func(n int) {
					for ; n > 0; n-- {
						if l := <-results; l.err == nil {
							closeConn(l.conn)
						}
					}
				}(pending)
				return r.conn, nil
			}
			errs = append(errs, fmt.Errorf("%s: %w", r.what, r.err))
			startTCP()
		}
	}
	return nil, errs
}

func closeConn(c any) {
	switch c := c.(type) {
	case *quicConn:
		c.close()
	case *tls.Conn:
		c.Close()
	}
}
