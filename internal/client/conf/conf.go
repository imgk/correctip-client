// Package conf reads and writes client configuration files, in the style
// of WireGuard's: one file per tunnel, named after it.
//
//	[Interface]
//	MTU = 1280
//	Queues = 4
//	BindInterface = eth0
//	Mark = 0x1c0
//
//	[Server]
//	URL = https://vpn.example.com
//	Client = alice
//	Password = s3cret
//	Transport = auto
//	CA = /etc/correctip/ca.pem
//	CAData = MIIB...
//
// Only URL and Client are required. Addresses come from the server. The
// extensions add keys (setExt).
package conf

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/imgk/correctip-client/internal/client"
)

// Limits of a configuration file.
const (
	MaxSize  = 64 << 10
	maxLines = 1000
)

// Config is one tunnel's configuration.
type Config struct {
	// Name is the tunnel's name: the file name without its extension. It
	// is not part of the file.
	Name string

	// [Interface]

	// MTU of the TUN device; 0 is the default (1280).
	MTU int
	// Queues of the TUN device (Linux); 0 is the default.
	Queues int
	// BindInterface is the physical interface for the connection to the
	// server; empty means the default route's.
	BindInterface string
	// Mark, if not 0, is the firewall mark (Linux SO_MARK) on the tunnel's
	// own sockets (its connections to the server), so that a router's
	// rules can leave them out of the tunnels.
	// Linux only.
	Mark uint32
	// [Server]

	// URL is the server: https://host[:port], with the network's path
	// for a named network: https://host[:port]/<network>. With several
	// URL lines, the last (what clients before 0.1.22 take).
	URL string
	// URLs are the URL lines when there are several (a server's IPv6
	// and IPv4 names, or several servers of one network), in the file's
	// order; nil with one. The client races them (Servers).
	URLs []string
	// Client is the client's name in the network (HTTP Basic user name).
	Client string
	// Password is empty if not set.
	Password  string
	Transport client.Transport
	// CAFiles are PEM files with extra CAs to trust.
	CAFiles []string
	// CAData are extra CA certificates (DER).
	CAData [][]byte

	// Ext is the extensions' settings (ext.go); in the open build, the
	// ones the file has that this build ignores (open.go)
	Ext
}

var nameRE = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)

// ValidName reports whether name can name a tunnel: 1 to 15 of
// a-z A-Z 0-9 _ = + . -, as WireGuard allows; it is also the name of the
// device on Linux and Windows, and part of file names.
func ValidName(name string) bool {
	return nameRE.MatchString(name) && name != "." && name != ".."
}

// NameFromPath returns the tunnel name of a configuration file: its base
// name without the extension.
func NameFromPath(path string) (string, error) {
	base := filepath.Base(path)
	name := strings.TrimSuffix(base, filepath.Ext(base))
	if !ValidName(name) {
		return "", fmt.Errorf("%s: the file name %q is not a valid tunnel name (1 to 15 of a-z A-Z 0-9 _ = + . -)", path, name)
	}
	return name, nil
}

// Load reads a configuration file; its name is the tunnel's.
func Load(path string) (*Config, error) {
	name, err := NameFromPath(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s:%w", path, err)
	}
	c.Name = name
	return c, nil
}

// lineError is an error on one line; Error starts with the line number so
// that callers can prefix a file name ("work.conf:7: ...").
type lineError struct {
	line int
	msg  string
}

func (e *lineError) Error() string {
	if e.line == 0 {
		return " " + e.msg
	}
	return fmt.Sprintf("%d: %s", e.line, e.msg)
}

// Parse parses a configuration. Name is left empty. Errors start with
// the line number.
func Parse(b []byte) (*Config, error) {
	if len(b) > MaxSize {
		return nil, &lineError{msg: fmt.Sprintf("larger than %d bytes", MaxSize)}
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	c := &Config{}
	section := ""
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), MaxSize)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo > maxLines {
			return nil, &lineError{lineNo, fmt.Sprintf("more than %d lines", maxLines)}
		}
		fail := func(format string, args ...any) error {
			return &lineError{lineNo, fmt.Sprintf(format, args...)}
		}
		raw := strings.TrimSpace(strings.TrimSuffix(sc.Text(), "\r"))
		if raw == "" || raw[0] == '#' {
			continue
		}
		if raw[0] == '[' {
			line := stripComment(raw)
			if !strings.HasSuffix(line, "]") {
				return nil, fail("bad section header %q", line)
			}
			switch s := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1])); s {
			case "interface", "server":
				if seen["["+s+"]"] {
					return nil, fail("section [%s] appears twice", line[1:len(line)-1])
				}
				seen["["+s+"]"] = true
				section = s
			default:
				return nil, fail("unknown section %s", line)
			}
			continue
		}
		k, v, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, fail("want Key = Value, got %q", raw)
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if key == "password" {
			v = strings.TrimSpace(v) // taken as written: # and = may be part of it
		} else {
			v = strings.TrimSpace(stripComment(v))
		}
		if section == "" {
			return nil, fail("%s outside a section", strings.TrimSpace(k))
		}
		if v == "" {
			return nil, fail("%s has no value", strings.TrimSpace(k))
		}
		id := section + "." + key
		if seen[id] && id != "server.ca" && id != "server.cadata" && id != "server.url" {
			return nil, fail("%s appears twice", strings.TrimSpace(k))
		}
		seen[id] = true
		if err := c.set(id, v); errors.Is(err, errUnknownKey) {
			return nil, fail("unknown key %s in [%s]", strings.TrimSpace(k), sectionNames[section])
		} else if err != nil {
			return nil, fail("%s: %v", strings.TrimSpace(k), err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, &lineError{lineNo + 1, err.Error()}
	}
	if len(c.URLs) < 2 {
		c.URLs = nil // one URL: URL alone
	}
	if err := c.Validate(); err != nil {
		return nil, &lineError{msg: err.Error()}
	}
	return c, nil
}

func stripComment(s string) string {
	if before, _, ok := strings.Cut(s, "#"); ok {
		return strings.TrimSpace(before)
	}
	return s
}

// set sets one key; id is "section.key", lower case.
func (c *Config) set(id, v string) error {
	switch id {
	case "interface.mtu":
		n, err := strconv.Atoi(v)
		if err != nil || n < 1280 || n > 65535 {
			return fmt.Errorf("%q: want 1280 to 65535", v)
		}
		c.MTU = n
	case "interface.queues":
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 256 {
			return fmt.Errorf("%q: want 1 to 256", v)
		}
		c.Queues = n
	case "interface.bindinterface":
		c.BindInterface = v
	case "interface.mark":
		n, err := strconv.ParseUint(v, 0, 32)
		if err != nil {
			return fmt.Errorf("%q: want a number, as 0x1c0", v)
		}
		c.Mark = uint32(n)
	case "server.url":
		c.URLs = append(c.URLs, v)
		c.URL = v
	case "server.client":
		c.Client = v
	case "server.password":
		c.Password = v
	case "server.transport":
		t, err := client.ParseTransport(v)
		if err != nil {
			return err
		}
		c.Transport = t
	case "server.ca":
		c.CAFiles = append(c.CAFiles, v)
	case "server.cadata":
		der, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return fmt.Errorf("not base64: %v", err)
		}
		c.CAData = append(c.CAData, der)
	default:
		return c.setExt(id, v)
	}
	return nil
}

var errUnknownKey = errors.New("unknown key")

var sectionNames = map[string]string{"interface": "Interface", "server": "Server"}

// Validate checks the configuration as Parse does.
func (c *Config) Validate() error {
	if c.Name != "" && !ValidName(c.Name) {
		return fmt.Errorf("%q is not a valid tunnel name", c.Name)
	}
	if c.URL == "" {
		return errors.New("[Server] URL is required")
	}
	path := ""
	for i, u := range c.Servers() {
		if _, err := client.ServerHost(u); err != nil {
			return fmt.Errorf("[Server] URL: %v", err)
		}
		p, err := url.Parse(u)
		if err != nil {
			return fmt.Errorf("[Server] URL: %v", err)
		}
		if i > 0 && strings.TrimSuffix(p.Path, "/") != path {
			return fmt.Errorf("[Server] URL %s: another network (%q) than the first URL's (%q)", u, p.Path, path)
		}
		path = strings.TrimSuffix(p.Path, "/")
	}
	if c.Client == "" {
		return errors.New("[Server] Client is required")
	}
	if strings.ContainsAny(c.Client, ":\r\n") {
		return errors.New("[Server] Client must not contain ':'")
	}
	if strings.ContainsAny(c.Password, "\r\n") || c.Password != strings.TrimSpace(c.Password) {
		return errors.New("[Server] Password must not start or end with spaces")
	}
	if c.MTU != 0 && (c.MTU < 1280 || c.MTU > 65535) {
		return fmt.Errorf("[Interface] MTU %d: want 1280 to 65535", c.MTU)
	}
	if c.Queues < 0 || c.Queues > 256 {
		return fmt.Errorf("[Interface] Queues %d: want 1 to 256", c.Queues)
	}
	if strings.ContainsAny(c.BindInterface, "#\r\n") || c.BindInterface != strings.TrimSpace(c.BindInterface) {
		return fmt.Errorf("[Interface] BindInterface %q", c.BindInterface)
	}
	if err := c.validateExt(); err != nil {
		return err
	}
	if _, err := client.ParseTransport(c.Transport.String()); err != nil {
		return fmt.Errorf("[Server] Transport: %v", err)
	}
	for _, f := range c.CAFiles {
		if f == "" || strings.ContainsAny(f, "#\r\n") || f != strings.TrimSpace(f) {
			return fmt.Errorf("[Server] CA %q", f)
		}
	}
	for i, der := range c.CAData {
		if _, err := x509.ParseCertificate(der); err != nil {
			return fmt.Errorf("[Server] CAData %d: %v", i+1, err)
		}
	}
	return nil
}

// Text returns the configuration file, password included if set.
func (c *Config) Text() string {
	var b strings.Builder
	var iface []string
	if c.MTU != 0 {
		iface = append(iface, "MTU = "+strconv.Itoa(c.MTU))
	}
	if c.Queues != 0 {
		iface = append(iface, "Queues = "+strconv.Itoa(c.Queues))
	}
	if c.BindInterface != "" {
		iface = append(iface, "BindInterface = "+c.BindInterface)
	}
	if c.Mark != 0 {
		iface = append(iface, fmt.Sprintf("Mark = 0x%x", c.Mark))
	}
	iface = append(iface, c.interfaceLinesExt()...)
	if len(iface) > 0 {
		b.WriteString("[Interface]\n")
		for _, l := range iface {
			b.WriteString(l + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("[Server]\n")
	for _, u := range c.Servers() {
		b.WriteString("URL = " + u + "\n")
	}
	b.WriteString("Client = " + c.Client + "\n")
	if c.Password != "" {
		b.WriteString("Password = " + c.Password + "\n")
	}
	if c.Transport != client.Auto {
		b.WriteString("Transport = " + c.Transport.String() + "\n")
	}
	for _, f := range c.CAFiles {
		b.WriteString("CA = " + f + "\n")
	}
	for _, der := range c.CAData {
		b.WriteString("CAData = " + base64.StdEncoding.EncodeToString(der) + "\n")
	}
	for _, l := range c.serverLinesExt() {
		b.WriteString(l + "\n")
	}
	return b.String()
}

// Servers are the tunnel's URLs: the URL lines when there are several
// (and URL is still the last of them), else URL alone.
func (c *Config) Servers() []string {
	if len(c.URLs) > 1 && c.URLs[len(c.URLs)-1] == c.URL {
		return slices.Clone(c.URLs)
	}
	return []string{c.URL}
}

// Clone returns a deep copy.
func (c *Config) Clone() *Config {
	d := *c
	d.URLs = slices.Clone(c.URLs)
	d.CAFiles = slices.Clone(c.CAFiles)
	d.CAData = make([][]byte, len(c.CAData))
	for i, der := range c.CAData {
		d.CAData[i] = slices.Clone(der)
	}
	if c.CAData == nil {
		d.CAData = nil
	}
	d.Ext = c.Ext.clone()
	return &d
}

// Redacted returns a copy without the password.
func (c *Config) Redacted() *Config {
	d := c.Clone()
	d.Password = ""
	return d
}

// KeepSecret takes the password from old if c has none: an edit that
// leaves the password out keeps it.
func (c *Config) KeepSecret(old *Config) {
	if c.Password == "" && old != nil {
		c.Password = old.Password
	}
}

// LogValue logs the configuration without its password.
func (c *Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", c.Name),
		slog.String("url", c.URL),
		slog.String("client", c.Client),
		slog.Bool("password_set", c.Password != ""),
		slog.String("transport", c.Transport.String()),
	)
}

// TLSConfig returns the TLS configuration: the system roots plus CAFiles
// (read only if allowFiles) and CAData.
func (c *Config) TLSConfig(allowFiles bool) (*tls.Config, error) {
	if len(c.CAFiles) == 0 && len(c.CAData) == 0 {
		return &tls.Config{}, nil
	}
	if len(c.CAFiles) > 0 && !allowFiles {
		return nil, errors.New("CA files are not allowed here; use CAData")
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	for _, f := range c.CAFiles {
		pem, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("CA: %w", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA %s: no PEM certificates", f)
		}
	}
	for _, der := range c.CAData {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("CAData: %w", err)
		}
		pool.AddCert(cert)
	}
	return &tls.Config{RootCAs: pool}, nil
}
