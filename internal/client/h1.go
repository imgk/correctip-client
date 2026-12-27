package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// requestH1 sends the HTTP/1.1 upgrade request on an established TLS
// connection, which the session then owns (it is closed on failure).
func (d *Dialer) requestH1(ctx context.Context, host string, tc *tls.Conn, join string) (Session, error) {
	stop := context.AfterFunc(ctx, func() { tc.SetDeadline(time.Now()) })
	defer stop()

	req := "GET " + d.templatePath() + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: connect-ip\r\n" +
		"Capsule-Protocol: ?1\r\n" +
		"Authorization: " + basicAuth(d.Client, d.Password) + "\r\n"
	x := d.requestExt(join, true)
	for _, kv := range x.headers {
		req += kv[0] + ": " + kv[1] + "\r\n"
	}
	req += "\r\n"
	if _, err := tc.Write([]byte(req)); err != nil {
		tc.Close()
		return nil, err
	}
	br := bufio.NewReader(tc)
	rsp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		tc.Close()
		return nil, err
	}
	if rsp.StatusCode != http.StatusSwitchingProtocols {
		tc.Close()
		return nil, refused(rsp.StatusCode, rsp.Header.Values)
	}
	if !strings.EqualFold(rsp.Header.Get("Upgrade"), "connect-ip") || rsp.Header.Get("Capsule-Protocol") != "?1" {
		tc.Close()
		return nil, fmt.Errorf("unexpected upgrade response: %v", rsp.Header)
	}

	ss := newStreamSession(H1, br, tc, tc)
	x.start(ss, rsp.Header.Values)
	x.response(ss.state, rsp.Header.Values)
	return ss.finish(ctx, stop, tc)
}
