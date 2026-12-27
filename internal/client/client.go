// Package client is the client side of a CONNECT-IP session (RFC 9484)
// with the connect_ip server: dialing over HTTP/3, HTTP/2 or HTTP/1.1 and
// receiving the addresses, routes and DNS servers it assigns.
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
)

// Transport is the HTTP version a session runs over.
type Transport string

// Transports. Auto tries HTTP/3, then HTTP/2, then HTTP/1.1.
const (
	Auto Transport = ""
	H3   Transport = "h3"
	H2   Transport = "h2"
	H1   Transport = "h1"
)

// ParseTransport parses "auto", "h3", "h2" or "h1".
func ParseTransport(s string) (Transport, error) {
	switch s {
	case "auto":
		return Auto, nil
	case "h3", "h2", "h1":
		return Transport(s), nil
	}
	return Auto, fmt.Errorf("unknown transport %q: use auto, h3, h2 or h1", s)
}

func (t Transport) String() string {
	if t == Auto {
		return "auto"
	}
	return string(t)
}

// Config is what the server assigned to the session.
type Config struct {
	Addresses []netip.Prefix
	Routes    []connectip.IPRoute
	DNS       []connectip.DNSConfiguration
	// ConfigExt is what the extensions take from the server (ext.go);
	// nothing in the open build
	ConfigExt
}

func (c Config) clone() Config {
	return Config{Addresses: slices.Clone(c.Addresses), Routes: slices.Clone(c.Routes), DNS: slices.Clone(c.DNS), ConfigExt: c.ConfigExt.clone()}
}

// Session is an open CONNECT-IP session.
type Session interface {
	// Transport is the HTTP version in use.
	Transport() Transport
	// Config returns the current configuration; it has addresses and
	// routes from the start.
	Config() Config
	// Updates delivers the full configuration whenever the server changes
	// it. Only the latest is kept if the receiver falls behind.
	Updates() <-chan Config
	// ReadPacket reads the next IP packet from the server. An error ends
	// the session.
	ReadPacket(b []byte) (int, error)
	// WritePacket sends an IP packet. A non-nil icmp is an ICMP error to
	// deliver back to the sender instead (packet too big).
	WritePacket(b []byte) (icmp []byte, err error)
	Close() error
}

// ErrNotVPN means the server answered like a website: wrong credentials,
// unknown user or wrong URL. The server is built to be indistinguishable
// from a website in these cases, so the reason cannot be told.
var ErrNotVPN = errors.New("the server answered like a website: wrong credentials, user or URL")

// notVPN wraps ErrNotVPN with the status the server answered with.
func notVPN(status int) error { return fmt.Errorf("%w (status %d)", ErrNotVPN, status) }

// MovedError means the network moved to another server: the server
// answered the login with a redirect to URL, the network's new server;
// Also are that server's other URLs (its other names), if the redirect has them
// (one MovedHeader line each, after URL's).
type MovedError struct {
	URL  string
	Also []string
}

func (e *MovedError) Error() string { return "the network moved to " + e.URL }

// URLs are URL and Also.
func (e *MovedError) URLs() []string { return append([]string{e.URL}, e.Also...) }

// MovedHeader carries a moved network's new URL on its redirect.
const MovedHeader = "Connect-Ip-Moved"

// refused is the error of a request the server did not accept, answered
// with status and the response's header values (values): a moved
// network's redirect (308 to https server URLs, in MovedHeader; those
// that are not are left out), an extension's refusal (refusedExt) or, as
// for anything else, ErrNotVPN.
func refused(status int, values func(name string) []string) error {
	if err := refusedExt(status, values); err != nil {
		return err
	}
	if status != http.StatusPermanentRedirect {
		return notVPN(status)
	}
	var e *MovedError
	for _, m := range values(MovedHeader) {
		if _, err := ServerHost(m); err != nil {
			continue
		}
		if e == nil {
			e = &MovedError{URL: m}
		} else if m != e.URL && !slices.Contains(e.Also, m) {
			e.Also = append(e.Also, m)
		}
	}
	if e == nil {
		return notVPN(status)
	}
	return e
}

// TemplatePath is the RFC 9484 default URI template path with a full
// tunnel requested: target and ipproto both *.
const TemplatePath = "/.well-known/masque/ip/*/*/"

// Dialer opens sessions to one server.
type Dialer struct {
	// Server is the server's URL: https://host[:port], with the network's
	// path if it is not the server's default network:
	// https://host[:port]/<network>.
	Server string
	// Addr is where to connect; the caller resolves the server name.
	Addr netip.AddrPort
	// Client and Password are sent as HTTP Basic credentials.
	Client, Password string
	// TLSConfig is the base TLS configuration (for example RootCAs);
	// ServerName and NextProtos are set per transport.
	TLSConfig *tls.Config
	// Control, if set, is applied to every socket before it connects
	// (see BindToInterface).
	Control Control
	// Transport selects the HTTP version; Auto races HTTP/3 against TCP
	// (HTTP/2, else HTTP/1.1) on every dial.
	Transport Transport
	// H3Timeout bounds the QUIC handshake in Auto mode; default 3s.
	H3Timeout time.Duration
	// TCPDelay is the head start of HTTP/3 in Auto mode: the TCP
	// connection starts after it, or as soon as QUIC fails; default 300ms.
	TCPDelay time.Duration
	// DialerExt is the extensions' settings (ext.go); nothing in the open
	// build
	DialerExt

	cacheOnce           sync.Once
	quicCache, tcpCache tls.ClientSessionCache // TLS session resumption
}

// Dial opens a session and waits until it has addresses and routes.
func (d *Dialer) Dial(ctx context.Context) (Session, error) {
	host, err := d.host()
	if err != nil {
		return nil, err
	}
	if !d.Addr.IsValid() {
		return nil, errors.New("client: no server address")
	}
	switch d.Transport {
	case Auto:
		return d.dialAuto(ctx, host)
	case H3:
		c, err := d.connectQUIC(ctx, host)
		if err != nil {
			return nil, err
		}
		return d.requestH3(ctx, host, c, "")
	case H2, H1:
		alpn := "h2"
		if d.Transport == H1 {
			alpn = "http/1.1"
		}
		tc, err := d.connectTLS(ctx, host, alpn)
		if err != nil {
			return nil, err
		}
		if d.Transport == H1 {
			return d.requestH1(ctx, host, tc, "")
		}
		return d.requestH2(ctx, host, tc, "")
	}
	return nil, fmt.Errorf("client: unknown transport %q", d.Transport)
}

// host returns the authority (host[:port]) from the server URL.
func (d *Dialer) host() (string, error) {
	h, err := ServerHost(d.Server)
	if err != nil {
		return "", fmt.Errorf("client: %w", err)
	}
	return h, nil
}

// templatePath is the request path: the network's path, if the URL has
// one, then the template (a named network is served under its name).
func (d *Dialer) templatePath() string { return ServerPath(d.Server) + TemplatePath }

// ServerPath returns a server URL's network path, "/<network>", or "" for
// the server's default network (a URL without a path).
func ServerPath(server string) string {
	u, err := url.Parse(server)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}

// validNetworkPath reports whether p is "", "/" or "/<network>" (1 to 32
// of a-z, 0-9, _ and -).
func validNetworkPath(p string) bool {
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return true
	}
	seg, ok := strings.CutPrefix(p, "/")
	if !ok || seg == "" || len(seg) > 32 {
		return false
	}
	for _, c := range seg {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ServerHost checks a server URL, https://host[:port][/<network>], and
// returns its authority (host[:port]).
func ServerHost(server string) (string, error) {
	u, err := url.Parse(server)
	if err != nil {
		return "", fmt.Errorf("server URL: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || !validNetworkPath(u.Path) || u.RawPath != "" ||
		u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return "", fmt.Errorf("server URL %q: want https://host[:port] or https://host[:port]/<network>", server)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return "", fmt.Errorf("server URL %q: bad port", server)
		}
	}
	return u.Host, nil
}

// network returns "udp4"/"udp6" or "tcp4"/"tcp6" for the server address.
func (d *Dialer) network(base string) string {
	if d.Addr.Addr().Is4() || d.Addr.Addr().Is4In6() {
		return base + "4"
	}
	return base + "6"
}

// configState holds a session's configuration and publishes changes.
type configState struct {
	mu      sync.Mutex
	cur     Config
	haveAdr bool
	haveRts bool
	ready   chan struct{} // closed once addresses and routes are known
	updates chan Config
}

func newConfigState() *configState {
	return &configState{ready: make(chan struct{}), updates: make(chan Config, 1)}
}

// set changes the configuration. Changes before the session is ready are
// not published: Dial returns them through Config.
// setAddresses records an address assignment; rejected entries (RFC 9484
// answers to requests this client never makes) are skipped.
func (s *configState) setAddresses(as []connectip.AssignedAddress) {
	ps := make([]netip.Prefix, 0, len(as))
	for _, a := range as {
		if !a.Rejected() {
			ps = append(ps, a.IPPrefix)
		}
	}
	s.set(func(c *Config) { c.Addresses = ps }, true, false)
}

func (s *configState) setRoutes(rs []connectip.IPRoute) {
	s.set(func(c *Config) { c.Routes = rs }, false, true)
}

func (s *configState) setDNS(cfg []connectip.DNSConfiguration) {
	s.set(func(c *Config) { c.DNS = cfg }, false, false)
}

// set applies f; addresses and routes say which of the two it provides.
func (s *configState) set(f func(*Config), addresses, routes bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.cur)
	wasReady := s.haveAdr && s.haveRts
	s.haveAdr = s.haveAdr || addresses
	s.haveRts = s.haveRts || routes
	switch {
	case !wasReady && s.haveAdr && s.haveRts:
		close(s.ready)
	case wasReady:
		select { // keep only the latest
		case <-s.updates:
		default:
		}
		s.updates <- s.cur.clone()
	}
}

func (s *configState) get() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur.clone()
}
