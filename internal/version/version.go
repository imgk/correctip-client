// Package version is the CorrectIP build's version, stamped at
// build time:
//
//	go build -trimpath -ldflags "-X github.com/imgk/correctip-client/internal/version.stamp=correctip-build:0.2.0~" ./cmd/correctip-admin
//
// The admin API's system info gives it; Of reads the version of a
// server build, to tell which servers are out of date.
package version

import (
	"bytes"
	"debug/buildinfo"
	"os"
	"strings"
)

// marker starts the stamp and end ends it: Of finds the version in a
// binary between them (a -trimpath build does not record -ldflags in its
// build information).
const (
	marker = "correctip-build:"
	end    = "~"
)

// stamp is set by -X; Version is it without the marker and the end.
var stamp = marker + "dev" + end

// Version is this build's version; "dev" when not stamped.
var Version = strings.TrimSuffix(strings.TrimPrefix(stamp, marker), end)

// Of returns the version stamped in the Go binary file ("" if none): the
// stamp found in the file, else (a build without -trimpath, stamped the
// old way) its build information's -ldflags.
func Of(file string) string {
	if b, err := os.ReadFile(file); err == nil {
		if v := scan(b); v != "" {
			return v
		}
	}
	bi, err := buildinfo.ReadFile(file)
	if err != nil {
		return ""
	}
	for _, s := range bi.Settings {
		if s.Key == "-ldflags" {
			return stamped(s.Value)
		}
	}
	return ""
}

// scan finds the stamp in a binary's bytes: the marker, a version
// (letters, digits, ".", "-", "+", "_") and the end mark; "dev" is none.
func scan(b []byte) string {
	for len(b) > 0 {
		i := bytes.Index(b, []byte(marker))
		if i < 0 {
			return ""
		}
		b = b[i+len(marker):]
		n := 0
		for n < len(b) && n < 64 && isVersionByte(b[n]) {
			n++
		}
		// only a version closed by the end mark: the marker alone (the
		// constant) is followed by other strings' bytes
		if v := string(b[:n]); v != "" && v != "dev" && n < len(b) && b[n] == end[0] {
			return v
		}
	}
	return ""
}

func isVersionByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '-' || c == '+' || c == '_'
}

// stamped is the version an -ldflags value stamps the old way
// (-X …version.Version=<v>; "" if none).
func stamped(ldflags string) string {
	const old = "-X github.com/imgk/correctip-client/internal/version.Version="
	i := strings.Index(ldflags, old)
	if i < 0 {
		return ""
	}
	v := ldflags[i+len(old):]
	if j := strings.IndexAny(v, " \t\"'"); j >= 0 {
		v = v[:j]
	}
	return v
}
