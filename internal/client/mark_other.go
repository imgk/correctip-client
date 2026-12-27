//go:build !linux

package client

import (
	"errors"
	"syscall"
)

// MarkSupported reports whether MarkSockets works on this system.
const MarkSupported = false

// MarkSockets is Linux only: elsewhere its Control fails.
func MarkSockets(uint32) Control {
	return func(string, string, syscall.RawConn) error {
		return errors.New("firewall marks (Mark) are supported on Linux only")
	}
}
