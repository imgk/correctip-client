package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// An HTTP/2 client for exactly one extended CONNECT stream (RFC 8441).
// Go's HTTP/2 client cannot send the :protocol pseudo-header (x/net's
// Transport wraps the standard library's on Go 1.27), so this speaks
// frames directly: SETTINGS, flow control in both directions, PING,
// GOAWAY and RST_STREAM.

const (
	h2StreamID = 1
	// settingEnableConnectProtocol is SETTINGS_ENABLE_CONNECT_PROTOCOL.
	settingEnableConnectProtocol http2.SettingID = 0x8
	// h2Window is the receive window we offer, for the stream and the
	// connection. Received data is acknowledged once it is consumed.
	h2Window = 1 << 20
	// h2DefaultWindow is the initial window of RFC 9113.
	h2DefaultWindow = 65535
	// h2MaxFrame is the largest frame we accept, as SETTINGS_MAX_FRAME_SIZE
	// (RFC 9113's default is 16 KiB). Go's HTTP/2 server writes each DATA
	// frame larger than its 4 KiB buffer from a goroutine of its own, one
	// frame at a time, and a 16 KiB frame with its header is two TLS
	// records: downloads ran at half the uploads' rate, most of the
	// server's CPU in those writes and the scheduler. Measured (real TUN,
	// h2 download, Mbit/s): 16 KiB 1250, 64 KiB 2040, 256 KiB 2600, 1 MiB
	// 2585: our server writes at most 256 KiB at a time (the capsule
	// writer's pending limit). A frame is read whole before its first
	// packet is delivered, so it is not larger: the server's frames grow
	// only when its writes back up (a saturated link, with its queue).
	h2MaxFrame = 256 << 10
)

// errNoExtendedConnect means the server does not offer extended CONNECT
// (Go's HTTP/2 server without GODEBUG=http2xconnect=1); Auto falls back to
// HTTP/1.1.
var errNoExtendedConnect = errors.New("the server does not support extended CONNECT over HTTP/2")

type h2Conn struct {
	nc net.Conn
	fr *http2.Framer // reads: the session's reader (Read) and the handshake; writes: under wmu
	// rsp are the response's header fields (handshake)
	rsp []hpack.HeaderField
	// wrote is set by every write; the keepalive pings an idle connection
	wrote atomic.Bool

	wmu sync.Mutex

	mu         sync.Mutex
	cond       *sync.Cond
	connWindow int64 // send windows
	strWindow  int64
	initWindow int64 // peer's SETTINGS_INITIAL_WINDOW_SIZE
	maxFrame   int
	err        error // set when the connection or stream ends

	// read side, used only by the session's reader (see Read)
	data    []byte // rest of the current DATA frame
	rerr    error  // why reading stopped (io.EOF at the end of the stream)
	unacked uint32 // received bytes not yet given back as window
}

// newH2Conn returns the HTTP/2 connection over nc, before its handshake.
func newH2Conn(nc net.Conn) *h2Conn {
	c := &h2Conn{nc: nc, fr: http2.NewFramer(nc, nc), connWindow: h2DefaultWindow, strWindow: h2DefaultWindow, initWindow: h2DefaultWindow, maxFrame: 16384}
	c.cond = sync.NewCond(&c.mu)
	c.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	c.fr.SetMaxReadFrameSize(h2MaxFrame)
	c.fr.MaxHeaderListSize = 64 << 10
	return c
}

// requestH2 sends the extended CONNECT request on an established TLS
// connection, which the session then owns (it is closed on failure).
func (d *Dialer) requestH2(ctx context.Context, host string, tc *tls.Conn, join string) (Session, error) {
	stop := context.AfterFunc(ctx, func() { tc.SetDeadline(time.Now()) })
	defer stop()
	if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
		tc.Close()
		return nil, fmt.Errorf("the server does not speak HTTP/2 (ALPN %q)", p)
	}

	c := newH2Conn(tc)
	x := d.requestExt(join, true)
	status, err := c.handshake(host, d.templatePath(), d.Client, d.Password, x.headers)
	if err != nil {
		tc.Close()
		return nil, err
	}
	if status != http.StatusOK {
		tc.Close()
		return nil, notVPN(status)
	}

	ss := newStreamSession(H2, bufio.NewReader(c), c, c)
	x.start(ss, c.values)
	x.response(ss.state, c.values)
	s, err := ss.finish(ctx, stop, tc)
	if err == nil {
		go c.keepalive()
	}
	return s, err
}

// handshake exchanges SETTINGS, sends the extended CONNECT request with
// the extra headers and returns the response status.
func (c *h2Conn) handshake(host, path, user, password string, extra [][2]string) (int, error) {
	if _, err := io.WriteString(c.nc, http2.ClientPreface); err != nil {
		return 0, err
	}
	if err := c.fr.WriteSettings(
		http2.Setting{ID: http2.SettingEnablePush, Val: 0},
		http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2Window},
		http2.Setting{ID: http2.SettingMaxFrameSize, Val: h2MaxFrame},
	); err != nil {
		return 0, err
	}
	if err := c.fr.WriteWindowUpdate(0, h2Window-h2DefaultWindow); err != nil {
		return 0, err
	}
	// the server's SETTINGS come first
	for {
		f, err := c.fr.ReadFrame()
		if err != nil {
			return 0, err
		}
		sf, ok := f.(*http2.SettingsFrame)
		if !ok || sf.IsAck() {
			if err := c.control(f); err != nil {
				return 0, err
			}
			continue
		}
		if v, ok := sf.Value(settingEnableConnectProtocol); !ok || v != 1 {
			return 0, errNoExtendedConnect
		}
		if err := c.control(f); err != nil {
			return 0, err
		}
		break
	}

	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	fields := [][2]string{
		{":method", http.MethodConnect},
		{":protocol", "connect-ip"},
		{":scheme", "https"},
		{":path", path},
		{":authority", host},
		{"capsule-protocol", "?1"},
		{"authorization", basicAuth(user, password)},
	}
	for _, kv := range extra {
		fields = append(fields, [2]string{strings.ToLower(kv[0]), kv[1]})
	}
	for _, kv := range fields {
		enc.WriteField(hpack.HeaderField{Name: kv[0], Value: kv[1], Sensitive: kv[0] == "authorization" || sensitiveExt(kv[0])})
	}
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: h2StreamID, BlockFragment: hb.Bytes(), EndHeaders: true}); err != nil {
		return 0, err
	}
	for {
		f, err := c.fr.ReadFrame()
		if err != nil {
			return 0, err
		}
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			if f.StreamID != h2StreamID {
				continue
			}
			status, err := strconv.Atoi(f.PseudoValue("status"))
			if err != nil {
				return 0, fmt.Errorf("bad :status %q", f.PseudoValue("status"))
			}
			if status/100 == 1 {
				continue
			}
			if status == http.StatusOK && (f.StreamEnded() || headerValue(f, "capsule-protocol") != "?1") {
				// a website answering any method with 200
				return 0, notVPN(status)
			}
			c.rsp = f.RegularFields()
			if status != http.StatusOK {
				return 0, refused(status, c.values)
			}
			return status, nil
		case *http2.RSTStreamFrame:
			return 0, fmt.Errorf("stream reset: %v", f.ErrCode)
		default:
			if err := c.control(f); err != nil {
				return 0, err
			}
		}
	}
}

// values are every value of the response's header name.
func (c *h2Conn) values(name string) []string {
	name = strings.ToLower(name)
	var out []string
	for _, hf := range c.rsp {
		if hf.Name == name {
			out = append(out, hf.Value)
		}
	}
	return out
}

func headerValue(f *http2.MetaHeadersFrame, name string) string {
	for _, hf := range f.RegularFields() {
		if hf.Name == name {
			return hf.Value
		}
	}
	return ""
}

// control handles connection-level frames. It returns an error for a
// frame that ends the connection.
func (c *h2Conn) control(f http2.Frame) error {
	switch f := f.(type) {
	case *http2.SettingsFrame:
		if f.IsAck() {
			return nil
		}
		err := f.ForeachSetting(func(s http2.Setting) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			switch s.ID {
			case http2.SettingInitialWindowSize:
				c.strWindow += int64(s.Val) - c.initWindow
				c.initWindow = int64(s.Val)
			case http2.SettingMaxFrameSize:
				c.maxFrame = int(s.Val)
			}
			return nil
		})
		if err != nil {
			return err
		}
		c.cond.Broadcast()
		c.wmu.Lock()
		defer c.wmu.Unlock()
		return c.fr.WriteSettingsAck()
	case *http2.WindowUpdateFrame:
		c.mu.Lock()
		switch f.StreamID {
		case 0:
			c.connWindow += int64(f.Increment)
		case h2StreamID:
			c.strWindow += int64(f.Increment)
		}
		c.mu.Unlock()
		c.cond.Broadcast()
	case *http2.PingFrame:
		if !f.IsAck() {
			c.wmu.Lock()
			defer c.wmu.Unlock()
			return c.fr.WritePing(true, f.Data)
		}
	case *http2.GoAwayFrame:
		// A graceful GOAWAY lets the open stream finish.
		if f.ErrCode != http2.ErrCodeNo || f.LastStreamID < h2StreamID {
			return fmt.Errorf("GOAWAY: %v", f.ErrCode)
		}
	}
	return nil
}

// Read returns the stream's data. It reads frames itself, handling
// control frames (window updates, SETTINGS, PING) on the way, so the
// session must be read continuously, which stream sessions require anyway.
// One goroutine reads at a time.
func (c *h2Conn) Read(p []byte) (int, error) {
	for len(c.data) == 0 {
		if c.rerr != nil {
			return 0, c.rerr
		}
		if err := c.nextFrame(); err != nil {
			c.rerr = err
			c.mu.Lock()
			if c.err == nil {
				c.err = err // writers stop too
			}
			c.mu.Unlock()
			c.cond.Broadcast()
		}
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	return n, nil
}

// nextFrame reads one frame. DATA becomes c.data; it stays valid until the
// next ReadFrame, which happens only once it is consumed.
func (c *h2Conn) nextFrame() error {
	f, err := c.fr.ReadFrame()
	if err != nil {
		return err
	}
	switch f := f.(type) {
	case *http2.DataFrame:
		if f.StreamID != h2StreamID {
			return nil
		}
		c.data = f.Data()
		// Give the window back in batches of a quarter window rather
		// than two frames per DATA frame. Padding counts too.
		if c.unacked += uint32(f.Length); c.unacked >= h2Window/4 && !f.StreamEnded() {
			c.wmu.Lock()
			err := c.fr.WriteWindowUpdate(0, c.unacked)
			if err == nil {
				err = c.fr.WriteWindowUpdate(h2StreamID, c.unacked)
			}
			c.wmu.Unlock()
			if err != nil {
				return err
			}
			c.unacked = 0
		}
		if f.StreamEnded() {
			// deliver the data first; the error is returned once it is read
			c.rerr = io.EOF
		}
	case *http2.MetaHeadersFrame:
		if f.StreamID == h2StreamID && f.StreamEnded() {
			return io.EOF // trailers
		}
	case *http2.RSTStreamFrame:
		if f.StreamID == h2StreamID {
			return fmt.Errorf("stream reset: %v", f.ErrCode)
		}
	default:
		return c.control(f)
	}
	return nil
}

// Write sends p as DATA on the stream, waiting for flow-control window.
func (c *h2Conn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		c.mu.Lock()
		for c.err == nil && (c.connWindow <= 0 || c.strWindow <= 0) {
			c.cond.Wait()
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return written, err
		}
		n := int64(len(p))
		n = min(n, c.connWindow, c.strWindow, int64(c.maxFrame))
		c.connWindow -= n
		c.strWindow -= n
		c.mu.Unlock()

		c.wmu.Lock()
		err := c.fr.WriteData(h2StreamID, false, p[:n])
		c.wmu.Unlock()
		c.wrote.Store(true)
		if err != nil {
			return written, err
		}
		written += int(n)
		p = p[n:]
	}
	return written, nil
}

// h2KeepaliveEvery is how often an idle connection sends a PING: its
// answer keeps the kernel's RTT for the connection current (for a client
// that compares its sessions) and the path's NAT mapping open.
var h2KeepaliveEvery = 15 * time.Second

// keepalive sends a PING after every h2KeepaliveEvery without a write,
// until the connection ends.
func (c *h2Conn) keepalive() {
	t := time.NewTicker(h2KeepaliveEvery)
	defer t.Stop()
	var data [8]byte
	for range t.C {
		c.mu.Lock()
		ended := c.err != nil
		c.mu.Unlock()
		if ended {
			return
		}
		if c.wrote.Swap(false) {
			continue
		}
		data[7]++
		c.wmu.Lock()
		err := c.fr.WritePing(false, data)
		c.wmu.Unlock()
		if err != nil {
			return
		}
	}
}

// Close resets the stream and closes the connection.
func (c *h2Conn) Close() error {
	c.mu.Lock()
	if c.err == nil {
		c.err = net.ErrClosed
	}
	c.mu.Unlock()
	c.cond.Broadcast()
	// a write stuck on a peer that stopped reading must not hold up Close
	c.nc.SetWriteDeadline(time.Now().Add(time.Second))
	c.wmu.Lock()
	c.fr.WriteRSTStream(h2StreamID, http2.ErrCodeCancel)
	c.wmu.Unlock()
	return c.nc.Close() // ends a pending Read
}
