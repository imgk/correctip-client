//go:build !windows

package cli

import "os"

// AdminName is the administrator's name.
const AdminName = "root"

// Privileged reports whether the program runs as the administrator.
func Privileged() bool { return os.Geteuid() == 0 }
