// Command correctip runs CONNECT-IP tunnels (RFC 9484) in the
// foreground, one per configuration file:
//
//	correctip FILE...
//	correctip version
//
// Each tunnel has its own TUN device, named after its file (work.conf:
// work; on macOS the next free utun). The addresses the server assigns go
// on the device as host addresses (/32, /128). Nothing else on the machine
// changes: no route, no DNS. The routes and nameservers the server tells
// are printed when the tunnel connects and whenever they change; set the
// routes you want through the device yourself, for example on Linux:
//
//	ip route add 10.89.0.0/24 dev work
//
// The tunnel's own connection to the server goes out through the
// interface of the default route (BindInterface sets another), so a route
// through the tunnel does not carry it.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/imgk/correctip-client/internal/client/basic"
	"github.com/imgk/correctip-client/internal/client/cli"
	"github.com/imgk/correctip-client/internal/client/conf"
	"github.com/imgk/correctip-client/internal/version"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

const usage = `usage: correctip FILE...   run the tunnels of these configuration files until interrupted
       correctip version   print the version
`

func run(ctx context.Context, args []string, getenv func(string) string, stdin *os.File, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stderr, usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	if args[0] == "version" {
		fmt.Fprintln(stdout, "correctip", version.Version)
		return 0
	}
	var tunnels []*basic.Tunnel
	names := map[string]string{}
	for _, f := range args {
		c, err := conf.Load(f)
		if err != nil {
			fmt.Fprintf(stderr, "correctip: %v\n", err)
			return 1
		}
		if other, ok := names[c.Name]; ok {
			fmt.Fprintf(stderr, "correctip: %s and %s name the same tunnel %q\n", other, f, c.Name)
			return 1
		}
		names[c.Name] = f
		if ks := c.IgnoredKeys(); len(ks) > 0 {
			fmt.Fprintf(stderr, "%s: %s: not in this build; ignored\n", c.Name, strings.Join(ks, ", "))
		}
		if mode, ok := cli.ReadableByOthers(f, c); ok {
			fmt.Fprintf(stderr, "%s: %s has a password and is readable by others (mode %o); chmod 600 it\n", c.Name, f, mode)
		}
		tunnels = append(tunnels, &basic.Tunnel{Config: c, Out: stderr})
	}
	if !cli.Privileged() {
		fmt.Fprintf(stderr, "correctip: must run as %s to create the TUN devices\n", cli.AdminName)
		return 1
	}
	for _, t := range tunnels {
		pw, err := cli.Password(t.Config, getenv, stdin, stderr)
		if err != nil {
			fmt.Fprintf(stderr, "correctip: %s: %v\n", t.Config.Name, err)
			return 1
		}
		t.Config.Password = pw
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	failed := 0
	for _, t := range tunnels {
		wg.Go(func() {
			if err := t.Run(ctx); err != nil {
				mu.Lock()
				failed++
				fmt.Fprintf(stderr, "%s: %v\n", t.Config.Name, err)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if failed > 0 {
		return 1
	}
	return 0
}
