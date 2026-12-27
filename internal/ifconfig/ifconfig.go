// Package ifconfig configures network interfaces without third-party
// libraries or external commands: netlink on Linux, ioctl and the routing
// socket on macOS, the IP Helper API on Windows.
//
// Only what the VPN needs is implemented. Closing a TUN device removes its
// addresses and routes; DeleteRoute is for a client applying a changed
// route set. Adding something that already exists and deleting something
// that does not succeed, so both can be repeated.
package ifconfig

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
)

// ErrNoDefaultRoute is returned by DefaultInterface if there is no usable
// default route.
var ErrNoDefaultRoute = errors.New("ifconfig: no default route")

// ErrUnsupported is returned on platforms other than Linux and macOS.
var ErrUnsupported = errors.New("ifconfig: only supported on Linux, macOS and Windows")

func opError(op, ifname string, err error) error {
	return fmt.Errorf("ifconfig: %s on %s: %w", op, ifname, err)
}

// validPrefix rejects zero, zoned and IPv4-mapped prefixes.
func validPrefix(p netip.Prefix) error {
	if !p.IsValid() {
		return errors.New("invalid prefix")
	}
	if p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return fmt.Errorf("prefix %s: zones and IPv4-mapped addresses are not supported", p)
	}
	return nil
}

// defaultRoute is a default route: its outgoing interface and a metric;
// lower is preferred.
type defaultRoute struct {
	index int
	//lint:ignore U1000 Linux and Windows sort by it; macOS's routing socket lists the routes in their order already
	metric uint32
}

// sortDefaultRoutes orders routes by metric, keeping the table order
// among equal metrics.
//
//lint:ignore U1000 Linux and Windows only (see defaultRoute.metric)
func sortDefaultRoutes(routes []defaultRoute) {
	slices.SortStableFunc(routes, func(a, b defaultRoute) int { return cmp.Compare(a.metric, b.metric) })
}

// pickDefault returns the name of the first route's interface that is not
// exclude.
func pickDefault(routes []defaultRoute, exclude string, name func(int) (string, error)) (string, error) {
	for _, r := range routes {
		n, err := name(r.index)
		if err != nil || n == exclude {
			continue
		}
		return n, nil
	}
	return "", ErrNoDefaultRoute
}

// interfaceName returns the name of an interface that is up.
func interfaceName(index int) (string, error) {
	ifi, err := net.InterfaceByIndex(index)
	if err != nil {
		return "", err
	}
	if ifi.Flags&net.FlagUp == 0 {
		return "", fmt.Errorf("interface %s is down", ifi.Name)
	}
	return ifi.Name, nil
}
