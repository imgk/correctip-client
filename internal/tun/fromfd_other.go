//go:build !linux && !darwin

package tun

// FromFD is for systems whose VPN frameworks hand over a TUN descriptor
// (Android, iOS); there are none here.
func FromFD(int, string) (Device, error) { return nil, ErrUnsupported }
