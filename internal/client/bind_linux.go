//go:build linux

package client

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// BindToInterface returns a Control function that binds sockets to the
// named interface (SO_BINDTODEVICE), so that their packets leave through
// it whatever other routes say. Needs CAP_NET_RAW (root).
func BindToInterface(ifname string) (Control, error) {
	if _, err := net.InterfaceByName(ifname); err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifname, err)
	}
	return func(_, _ string, c syscall.RawConn) error {
		return rawControl(c, func(fd uintptr) error {
			if err := unix.BindToDevice(int(fd), ifname); err != nil {
				return fmt.Errorf("binding to %s: %w", ifname, err)
			}
			return nil
		})
	}, nil
}

// MarkSupported reports whether MarkSockets works on this system.
const MarkSupported = true

// MarkSockets returns a Control function that sets the firewall mark
// (SO_MARK) on sockets, so that the firewall's rules can tell them apart.
// Needs CAP_NET_ADMIN (root).
func MarkSockets(mark uint32) Control {
	return func(_, _ string, c syscall.RawConn) error {
		return rawControl(c, func(fd uintptr) error {
			if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
				return fmt.Errorf("marking the socket 0x%x: %w", mark, err)
			}
			return nil
		})
	}
}
