// Package basic runs a tunnel the plain way: one CONNECT-IP session
// (RFC 9484) between a TUN device and a server. It changes nothing outside
// its own device: the addresses the server assigns go on the device as
// host addresses (/32, /128); the routes and nameservers the server tells
// are printed, for the user to set as they choose.
package basic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/quic-go/connect-ip-go"

	"github.com/imgk/correctip-client/internal/client"
	"github.com/imgk/correctip-client/internal/client/conf"
	"github.com/imgk/correctip-client/internal/ifconfig"
	"github.com/imgk/correctip-client/internal/packet"
	"github.com/imgk/correctip-client/internal/tun"
)

// Waits between attempts: from minWait, doubling to maxWait; a session
// that lasted longer than steady starts over from minWait.
const (
	minWait = time.Second
	maxWait = 30 * time.Second
	steady  = time.Minute
	// dialTimeout bounds one attempt to open a session.
	dialTimeout = 30 * time.Second
	// refusedFor is how long a tunnel that has connected keeps trying
	// through the server's refusals (a restarting server gives them too).
	refusedFor = 10 * time.Minute
	// maxMoves is how many redirects in a row are followed.
	maxMoves = 4
)

// errRedirects stops a tunnel: its servers redirect too often, or in a
// loop.
var errRedirects = errors.New("the network's servers redirect the client in circles")

// Tunnel is one tunnel.
type Tunnel struct {
	Config *conf.Config
	// Out is where the tunnel says what happens.
	Out io.Writer

	// Sys is the host; nil: the real one.
	Sys Sys

	mu    sync.Mutex
	urls  []string              // where to connect: the file's URLs, or where the network moved
	added map[netip.Prefix]bool // the addresses on the device
	shown string                // what was last printed of the routes and nameservers
	dev   tun.Device
	sess  atomic.Pointer[sessionRef]
	// connected is set once a session opened
	connected atomic.Bool
	outMu     sync.Mutex
}

// sessionRef holds the current session (an interface in an atomic
// pointer).
type sessionRef struct{ client.Session }

// Sys is what a tunnel needs from the host.
type Sys interface {
	OpenDevice(name string, queues, mtu int) (tun.Device, error)
	AddAddr(dev string, p netip.Prefix) error
	DefaultInterface(v6 bool, exclude string) (string, error)
	Bind(iface string) (client.Control, error)
	LookupHost(ctx context.Context, host string) ([]netip.Addr, error)
	Dial(ctx context.Context, d *client.Dialer) (client.Session, error)
}

// Run runs the tunnel until ctx ends, reconnecting when the session ends.
// It returns early when the device cannot be made, or when the server
// refuses the client (client.ErrNotVPN: wrong client, password or URL)
// before its first session, or for refusedFor after it, or when its
// servers redirect it in circles.
func (t *Tunnel) Run(ctx context.Context) error {
	c := t.Config
	if t.Sys == nil {
		t.Sys = osSys{}
	}
	t.urls = c.Servers()
	t.added = map[netip.Prefix]bool{}
	mtu := c.MTU
	if mtu == 0 {
		mtu = tun.DefaultMTU
	}
	name := c.Name
	if runtime.GOOS == "darwin" {
		name = "utun" // the next free one
	}
	queues := c.Queues
	if queues == 0 {
		queues = tun.DefaultQueues()
	}
	dev, err := t.Sys.OpenDevice(name, queues, mtu)
	if err != nil {
		return err
	}
	t.dev = dev
	defer dev.Close()
	t.say("device %s is up (MTU %d)", dev.Name(), mtu)

	var readers sync.WaitGroup
	for _, q := range tun.Queues(dev) {
		readers.Go(func() { t.fromDevice(q, mtu) })
	}
	defer readers.Wait()
	defer dev.Close() // ends the readers

	wait := minWait
	var refused time.Time // since when every attempt was refused
	for {
		start := time.Now()
		err := t.once(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errRedirects) {
			return err
		}
		if !errors.Is(err, client.ErrNotVPN) {
			refused = time.Time{}
		} else if !t.connected.Load() {
			return err
		} else if refused.IsZero() {
			refused = start
		} else if time.Since(refused) > refusedFor {
			return err
		}
		if time.Since(start) > steady {
			wait = minWait
		}
		t.say("%v; connecting again in %s", err, wait)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		wait = min(2*wait, maxWait)
	}
}

// once opens a session and runs it until it ends.
func (t *Tunnel) once(ctx context.Context) error {
	s, via, err := t.dial(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	t.say("connected to %s over %s", via, s.Transport())
	t.connected.Store(true)
	t.apply(s.Config())
	t.sess.Store(&sessionRef{s})
	defer t.sess.Store(nil)

	done := make(chan error, 1)
	go func() { done <- t.toDevice(s) }()
	for {
		select {
		case <-ctx.Done():
			s.Close()
			<-done
			return ctx.Err()
		case err := <-done:
			return fmt.Errorf("the session ended: %w", err)
		case cfg := <-s.Updates():
			t.apply(cfg)
		}
	}
}

// dial tries the URLs and their addresses in order. A redirect (the
// network moved) is followed for as long as the tunnel runs: up to
// maxMoves in a row, never back to a server of the chain.
func (t *Tunnel) dial(ctx context.Context) (client.Session, string, error) {
	c := t.Config
	tlsConf, err := c.TLSConfig(true)
	if err != nil {
		return nil, "", err
	}
	var errs []error
	chain := map[string]bool{}
moves:
	for range maxMoves + 1 {
		t.mu.Lock()
		urls := slices.Clone(t.urls)
		t.mu.Unlock()
		for _, u := range urls {
			chain[u] = true
		}
		for _, u := range urls {
			host, err := client.ServerHost(u)
			if err != nil {
				return nil, "", err
			}
			name, port := splitHostPort(host)
			lctx, cancel := context.WithTimeout(ctx, dialTimeout)
			addrs, err := t.Sys.LookupHost(lctx, name)
			cancel()
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", u, err))
				continue
			}
			for _, a := range addrs {
				ap := netip.AddrPortFrom(a.Unmap(), port)
				ctl, err := t.control(a.Unmap().Is6())
				if err != nil {
					return nil, "", err
				}
				d := &client.Dialer{Server: u, Addr: ap, Client: c.Client, Password: c.Password, TLSConfig: tlsConf, Control: ctl, Transport: c.Transport}
				dctx, cancel := context.WithTimeout(ctx, dialTimeout)
				s, err := t.Sys.Dial(dctx, d)
				cancel()
				if err == nil {
					return s, u + " (" + ap.String() + ")", nil
				}
				var moved *client.MovedError
				if errors.As(err, &moved) {
					if slices.ContainsFunc(moved.URLs(), func(u string) bool { return chain[u] }) {
						return nil, "", fmt.Errorf("%w: %s redirects back to %s", errRedirects, u, moved.URL)
					}
					t.say("the network moved to %s: update the file's URL", moved.URL)
					t.mu.Lock()
					t.urls = moved.URLs()
					t.mu.Unlock()
					continue moves
				}
				if errors.Is(err, client.ErrNotVPN) {
					return nil, "", fmt.Errorf("%s refused the client: %w", u, err)
				}
				errs = append(errs, fmt.Errorf("%s (%s): %w", u, ap, err))
				if ctx.Err() != nil {
					return nil, "", ctx.Err()
				}
			}
		}
		return nil, "", errors.Join(errs...)
	}
	return nil, "", fmt.Errorf("%w: more than %d in a row", errRedirects, maxMoves)
}

// control binds the tunnel's sockets to BindInterface, by default the
// interface of the default route other than the tunnel's device (so that
// routes the user sets into the tunnel do not carry its own connection),
// and marks them (Mark).
func (t *Tunnel) control(v6 bool) (client.Control, error) {
	var cs []client.Control
	iface := t.Config.BindInterface
	if iface == "" {
		iface, _ = t.Sys.DefaultInterface(v6, t.dev.Name()) // none: not bound
	}
	if iface != "" {
		ctl, err := t.Sys.Bind(iface)
		if err != nil {
			return nil, fmt.Errorf("binding to %s: %w", iface, err)
		}
		cs = append(cs, ctl)
	}
	if t.Config.Mark != 0 {
		cs = append(cs, client.MarkSockets(t.Config.Mark))
	}
	return client.Controls(cs...), nil
}

// apply puts the session's addresses on the device as host addresses and
// prints the routes and nameservers when they change.
func (t *Tunnel) apply(cfg client.Config) {
	name := t.dev.Name()
	var have []netip.Prefix
	for _, p := range cfg.Addresses {
		h := netip.PrefixFrom(p.Addr(), p.Addr().BitLen())
		have = append(have, h)
		t.mu.Lock()
		on := t.added[h]
		t.mu.Unlock()
		if on {
			continue
		}
		if err := t.Sys.AddAddr(name, h); err != nil {
			t.say("adding the address %s to %s: %v", h, name, err)
			continue
		}
		t.mu.Lock()
		t.added[h] = true
		t.mu.Unlock()
	}
	t.mu.Lock()
	var stale []string
	for p := range t.added {
		if !slices.Contains(have, p) {
			stale = append(stale, p.String())
		}
	}
	t.mu.Unlock()
	slices.Sort(stale)
	lines := []string{"addresses: " + join(have)}
	if len(stale) > 0 {
		lines = append(lines, "no longer assigned (restart the tunnel to remove): "+strings.Join(stale, ", "))
	}
	lines = append(lines, "routes: "+routesText(cfg.Routes))
	if ns := nameservers(cfg.DNS); ns != "" {
		lines = append(lines, "nameservers: "+ns)
	}
	if d := searchDomains(cfg.DNS); d != "" {
		lines = append(lines, "search domains: "+d)
	}
	text := strings.Join(lines, "\n")
	t.mu.Lock()
	changed := text != t.shown
	t.shown = text
	t.mu.Unlock()
	if changed {
		for _, l := range lines {
			t.say("%s", l)
		}
	}
}

// fromDevice moves packets from a queue of the device to the session; the
// ICMP errors the session returns (packet too big) go back to the device.
func (t *Tunnel) fromDevice(q tun.Device, mtu int) {
	err := tun.ReadPackets(q, mtu, func(pkt []byte) {
		r := t.sess.Load()
		if r == nil {
			return // between sessions
		}
		icmp, err := r.WritePacket(pkt)
		if err == nil && icmp != nil {
			t.dev.Write(icmp)
		}
	}, func() {})
	if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
		t.say("reading %s: %v", q.Name(), err)
	}
}

// toDevice moves packets from the session to the device until the session
// ends.
func (t *Tunnel) toDevice(s client.Session) error {
	buf := make([]byte, 65535)
	for {
		n, err := s.ReadPacket(buf)
		if err != nil {
			return err
		}
		if n > 0 {
			t.dev.Write(buf[:n])
		}
	}
}

func (t *Tunnel) say(format string, args ...any) {
	t.outMu.Lock()
	defer t.outMu.Unlock()
	fmt.Fprintf(t.Out, "%s: %s\n", t.Config.Name, fmt.Sprintf(format, args...))
}

// routesText lists the routes as prefixes; a route of one IP protocol
// says so.
func routesText(routes []connectip.IPRoute) string {
	var out []string
	for _, r := range routes {
		ps := packet.RangePrefixes(r.StartIP, r.EndIP)
		for _, p := range ps {
			s := p.String()
			if r.IPProtocol != 0 {
				s += fmt.Sprintf(" (protocol %d)", r.IPProtocol)
			}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

// nameservers lists the nameservers the server tells: their addresses,
// with the name to check for DNS over TLS or HTTPS.
func nameservers(dns []connectip.DNSConfiguration) string {
	var out []string
	for _, c := range dns {
		for _, ns := range c.Nameservers {
			var as []string
			for _, a := range ns.IPv4Addresses {
				as = append(as, a.String())
			}
			for _, a := range ns.IPv6Addresses {
				as = append(as, a.String())
			}
			s := strings.Join(as, " ")
			if ns.AuthenticationDomainName != "" {
				s += " (" + ns.AuthenticationDomainName + ")"
			}
			out = append(out, s)
		}
	}
	return strings.Join(out, ", ")
}

func searchDomains(dns []connectip.DNSConfiguration) string {
	var out []string
	for _, c := range dns {
		out = append(out, c.SearchDomains...)
	}
	return strings.Join(out, ", ")
}

func join(ps []netip.Prefix) string {
	if len(ps) == 0 {
		return "none"
	}
	ss := make([]string, len(ps))
	for i, p := range ps {
		ss[i] = p.String()
	}
	return strings.Join(ss, ", ")
}

// splitHostPort splits an authority (host[:port], an IPv6 host in
// brackets); the port is 443 when it has none.
func splitHostPort(authority string) (string, uint16) {
	host, p, err := net.SplitHostPort(authority)
	if err != nil {
		return strings.Trim(authority, "[]"), 443
	}
	var port uint16 = 443
	fmt.Sscan(p, &port)
	return host, port
}

// osSys is the real host.
type osSys struct{}

func (osSys) OpenDevice(name string, queues, mtu int) (tun.Device, error) {
	dev, _, err := tun.OpenDevice(name, queues)
	if err != nil {
		return nil, fmt.Errorf("creating the TUN device %s: %w", name, err)
	}
	if err := ifconfig.SetMTU(dev.Name(), mtu); err != nil {
		dev.Close()
		return nil, err
	}
	if err := ifconfig.SetUp(dev.Name()); err != nil {
		dev.Close()
		return nil, err
	}
	return dev, nil
}

func (osSys) AddAddr(dev string, p netip.Prefix) error { return ifconfig.AddAddr(dev, p) }

func (osSys) DefaultInterface(v6 bool, exclude string) (string, error) {
	return ifconfig.DefaultInterface(v6, exclude)
}

func (osSys) Bind(iface string) (client.Control, error) { return client.BindToInterface(iface) }

func (osSys) LookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func (osSys) Dial(ctx context.Context, d *client.Dialer) (client.Session, error) { return d.Dial(ctx) }
