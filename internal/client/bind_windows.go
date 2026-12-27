//go:build windows

package client

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF and IPV6_UNICAST_IF (ws2ipdef.h).
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// BindToInterface returns a Control function that binds sockets to the
// named interface (IP_UNICAST_IF / IPV6_UNICAST_IF), so that their packets
// leave through it whatever other routes say.
func BindToInterface(ifname string) (Control, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifname, err)
	}
	index := uint32(ifi.Index)
	return func(network, _ string, c syscall.RawConn) error {
		return rawControl(c, func(fd uintptr) error {
			var err error
			if strings.HasSuffix(network, "6") {
				err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIf, int(index))
			} else {
				// IPv4 wants the index in network byte order
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], index)
				err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(binary.NativeEndian.Uint32(b[:])))
			}
			if err != nil {
				return fmt.Errorf("binding to %s: %w", ifname, err)
			}
			return nil
		})
	}, nil
}
