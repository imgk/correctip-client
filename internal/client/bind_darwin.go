//go:build darwin

package client

import (
	"fmt"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// BindToInterface returns a Control function that binds sockets to the
// named interface (IP_BOUND_IF / IPV6_BOUND_IF), so that their packets
// leave through it whatever other routes say.
func BindToInterface(ifname string) (Control, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifname, err)
	}
	index := ifi.Index
	return func(network, _ string, c syscall.RawConn) error {
		return rawControl(c, func(fd uintptr) error {
			var err error
			if strings.HasSuffix(network, "6") {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
			} else {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
			}
			if err != nil {
				return fmt.Errorf("binding to %s: %w", ifname, err)
			}
			return nil
		})
	}, nil
}
