package conf

import (
	"slices"
	"strings"
)

// Ext: the settings of the features this build does not have are
// ignored; Ignored are those the file has, as written, for a warning.
type Ext struct {
	Ignored []string
}

func (e Ext) clone() Ext { return Ext{Ignored: slices.Clone(e.Ignored)} }

// ignored are the keys of the features this build does not have.
var ignored = map[string]bool{
	"interface.dns": true, "interface.lockdown": true, "interface.shaping": true,
	"interface.portmapping": true, "interface.shareservices": true,
	"interface.portalcheck": true, "interface.portalcheckurl": true,
	"server.subnets": true, "server.sharelan": true,
}

func (c *Config) setExt(id, v string) error {
	switch {
	case id == "server.allowedroutes" || id == "server.serverroutes" || id == "server.directpeers":
		return nil // older files' keys, gone
	case !ignored[id]:
		return errUnknownKey
	}
	_, key, _ := strings.Cut(id, ".")
	if k := displayKey(key); !slices.Contains(c.Ignored, k) {
		c.Ignored = append(c.Ignored, k)
	}
	return nil
}

// displayKey is a key as the files write it.
func displayKey(k string) string {
	for _, n := range []string{"DNS", "Lockdown", "Shaping", "PortMapping", "ShareServices", "PortalCheckURL", "PortalCheck", "Subnets", "ShareLAN"} {
		if strings.EqualFold(n, k) {
			return n
		}
	}
	return k
}

func (c *Config) validateExt() error          { return nil }
func (c *Config) interfaceLinesExt() []string { return nil }
func (c *Config) serverLinesExt() []string    { return nil }

// IgnoredKeys are the keys of the file this build ignores.
func (c *Config) IgnoredKeys() []string { return c.Ignored }
