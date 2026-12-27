//go:build windows

package cli

import "golang.org/x/sys/windows"

// AdminName is the administrator's name.
const AdminName = "Administrator"

// Privileged reports whether the program runs elevated.
func Privileged() bool { return windows.GetCurrentProcessToken().IsElevated() }
