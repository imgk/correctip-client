package client

import "syscall"

// Control is a socket control function, as in net.Dialer.Control.
type Control = func(network, address string, c syscall.RawConn) error

// rawControl runs set on the socket's file descriptor.
func rawControl(c syscall.RawConn, set func(fd uintptr) error) error {
	var serr error
	if err := c.Control(func(fd uintptr) { serr = set(fd) }); err != nil {
		return err
	}
	return serr
}

// Controls returns a Control that runs each of cs (nil ones skipped) in
// turn, stopping at the first error; nil if there are none.
func Controls(cs ...Control) Control {
	var all []Control
	for _, c := range cs {
		if c != nil {
			all = append(all, c)
		}
	}
	switch len(all) {
	case 0:
		return nil
	case 1:
		return all[0]
	}
	return func(network, address string, c syscall.RawConn) error {
		for _, f := range all {
			if err := f(network, address, c); err != nil {
				return err
			}
		}
		return nil
	}
}
