//go:build linux || darwin

package tun

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// FromFD wraps a TUN descriptor that the operating system's VPN framework
// handed over (Android's VpnService, iOS's packet tunnel provider): a
// plain TUN on Linux and Android, a utun with its 4-byte address-family
// header on macOS and iOS. The descriptor is duplicated, so closing the
// device leaves the caller's copy open. One queue, no offload.
func FromFD(fd int, name string) (Device, error) {
	dup, err := unix.Dup(fd)
	if err != nil {
		return nil, fmt.Errorf("tun: duplicating descriptor %d: %w", fd, err)
	}
	unix.CloseOnExec(dup)
	// non-blocking, so that Go's poller waits on it and Close ends a read
	if err := unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return nil, fmt.Errorf("tun: %w", err)
	}
	return wrapFile(os.NewFile(uintptr(dup), name), name), nil
}
