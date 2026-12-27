// Package cli holds what the command-line clients share: the tunnel's
// password, the check of its file's permissions, and whether the program
// runs as the administrator.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"

	"golang.org/x/term"

	"github.com/imgk/correctip-client/internal/client/conf"
)

// Password returns the password: from the configuration, then
// $CORRECTIP_PASSWORD, then a prompt if stdin is a terminal.
func Password(c *conf.Config, getenv func(string) string, stdin *os.File, stderr io.Writer) (string, error) {
	if c.Password != "" {
		return c.Password, nil
	}
	if p := getenv("CORRECTIP_PASSWORD"); p != "" {
		return p, nil
	}
	if stdin == nil || !term.IsTerminal(int(stdin.Fd())) {
		return "", errors.New("no password: set Password in the configuration or $CORRECTIP_PASSWORD")
	}
	fmt.Fprintf(stderr, "Password for %s (%s): ", c.Client, c.Name)
	b, err := term.ReadPassword(int(stdin.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", errors.New("empty password")
	}
	return string(b), nil
}

// ReadableByOthers reports whether path, the file of c, has a password
// and can be read by others (as wg-quick warns), with its mode; never on
// Windows.
func ReadableByOthers(path string, c *conf.Config) (os.FileMode, bool) {
	if runtime.GOOS == "windows" || c.Password == "" {
		return 0, false
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm()&0o077 == 0 {
		return 0, false
	}
	return fi.Mode().Perm(), true
}
