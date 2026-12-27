//go:build !linux && !darwin

package sockopt

import "errors"

// Windows has no TCP_NOTSENT_LOWAT: it sizes send buffers by the link's
// bandwidth-delay product itself (ideal send backlog).
func setNotSentLowat(uintptr, int) error { return errors.ErrUnsupported }
