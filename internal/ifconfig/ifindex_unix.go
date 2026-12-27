//go:build linux || darwin

package ifconfig

import "net"

// ifIndex is the index of the interface named ifname.
func ifIndex(ifname string) (int, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return 0, err
	}
	return ifi.Index, nil
}
