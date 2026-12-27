package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/yosida95/uritemplate/v3"
)

// h3Session is a session over HTTP/3, run by connect-ip-go.
type h3Session struct {
	conn  *connectip.Conn
	qc    *quicConn // the QUIC connection and the socket it owns
	state *configState
}

// requestH3 sends the CONNECT-IP request on an established QUIC
// connection, which the session then owns (it is closed on failure).
func (d *Dialer) requestH3(ctx context.Context, host string, c *quicConn, join string) (Session, error) {
	fail := func(err error) (Session, error) {
		c.close()
		return nil, err
	}
	tmpl, err := uritemplate.New("https://" + host + d.templatePath())
	if err != nil {
		return fail(err)
	}
	req, err := connectip.NewRequest(ctx, tmpl)
	if err != nil {
		return fail(err)
	}
	req.Header().Set("Authorization", basicAuth(d.Client, d.Password))
	x := d.requestExt(join, false)
	for _, kv := range x.headers {
		req.Header().Set(kv[0], kv[1])
	}
	tr := &connectip.Transport{
		QUICConfig: quicConfig(),
		DialAddr: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
			return c.conn, nil
		},
	}
	conn, rsp, err := tr.Dial(req)
	if err != nil {
		if rsp != nil && rsp.StatusCode != http.StatusOK {
			return fail(refused(rsp.StatusCode, rsp.Header.Values))
		}
		return fail(err)
	}
	// A website that answers any method with 200 (respond, a reverse
	// proxy) is not a CONNECT-IP server: the server's answer carries
	// Capsule-Protocol, as over HTTP/2 and HTTP/1.1.
	if rsp.Header.Get("Capsule-Protocol") != "?1" {
		conn.Close()
		return fail(notVPN(rsp.StatusCode))
	}

	s := &h3Session{conn: conn, qc: c, state: newConfigState()}
	x.response(s.state, rsp.Header.Values)
	go s.receive()
	select {
	case <-s.state.ready:
		return s, nil
	case <-ctx.Done():
		s.Close()
		return nil, fmt.Errorf("waiting for addresses and routes: %w", ctx.Err())
	}
}

// receive drains connect-ip-go's update queues until the connection
// closes. They must be drained: a full address queue closes the session.
func (s *h3Session) receive() {
	ctx := context.Background()
	go func() {
		for {
			as, err := s.conn.ReceiveAddressAssignment(ctx)
			if err != nil {
				return
			}
			s.state.setAddresses(as)
		}
	}()
	go func() {
		for {
			cfg, err := s.conn.ReceiveDNSConfiguration(ctx)
			if err != nil {
				return
			}
			s.state.setDNS(cfg)
		}
	}()
	for {
		routes, err := s.conn.Routes(ctx)
		if err != nil {
			return
		}
		s.state.setRoutes(routes)
	}
}

func (s *h3Session) Transport() Transport   { return H3 }
func (s *h3Session) Config() Config         { return s.state.get() }
func (s *h3Session) Updates() <-chan Config { return s.state.updates }

func (s *h3Session) ReadPacket(b []byte) (int, error)     { return s.conn.ReadPacket(b) }
func (s *h3Session) WritePacket(b []byte) ([]byte, error) { return s.conn.WritePacket(b) }

func (s *h3Session) Close() error {
	err := s.conn.Close()
	s.qc.close()
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	return err
}
