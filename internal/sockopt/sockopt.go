// Package sockopt sets socket options on connections that may be wrapped
// (TLS, Caddy's listener wrappers).
package sockopt

import (
	"net"
	"reflect"
	"syscall"
)

// NotSentLowat bounds the bytes a stream transport's socket keeps unsent:
// writes wait beyond it, so packets wait in the capsule writer's queue,
// where CoDel sees and drops them, not in a send buffer the kernel grows
// to MBs.
const NotSentLowat = 32 << 10

// LimitUnsent sets TCP_NOTSENT_LOWAT (NotSentLowat) on c's TCP socket, if
// c is or wraps one and the system has the option. It reports whether it
// was set.
func LimitUnsent(c net.Conn) bool {
	sc := socketOf(c)
	if sc == nil {
		return false
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = setNotSentLowat(fd, NotSentLowat) }); err != nil {
		return false
	}
	return serr == nil
}

// socketOf finds the socket under c: through NetConn (crypto/tls), or an
// exported field Conn (an embedded net.Conn, as Caddy's wrappers have).
func socketOf(c net.Conn) syscall.Conn {
	for range 8 {
		switch x := c.(type) {
		case nil:
			return nil
		case *net.TCPConn:
			return x
		case interface{ NetConn() net.Conn }:
			c = x.NetConn()
			continue
		}
		v := reflect.ValueOf(c)
		for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
			if v.IsNil() {
				return nil
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return nil
		}
		f := v.FieldByName("Conn")
		if !f.IsValid() || !f.CanInterface() {
			return nil
		}
		inner, ok := f.Interface().(net.Conn)
		if !ok || inner == c {
			return nil
		}
		c = inner
	}
	return nil
}
