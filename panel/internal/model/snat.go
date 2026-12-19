package model

import (
	"errors"
	"net/netip"
	"strings"
)

// Keep the original policy field for legacy records. An explicit pool has
// a distinct wire value so older engines reject it instead of masquerading.
func (c Connection) sourcePolicy() (string, error) {
	if c.SNAT != "masquerade" && c.SNAT != "preserve" {
		return "", errors.New("invalid source-address policy")
	}
	if len(c.SNATPool) == 0 {
		return c.SNAT, nil
	}
	if c.Engine != "nftables" || c.SNAT != "masquerade" || strings.Contains(c.Bind, ":") || len(c.SNATPool) < 2 || len(c.SNATPool) > 16 {
		return "", errors.New("SNAT pools require nftables and 2–16 local IPv4 addresses")
	}
	seen := make(map[string]bool, len(c.SNATPool))
	for _, ip := range c.SNATPool {
		addr, err := netip.ParseAddr(ip)
		if err != nil || !addr.Is4() || addr.IsLoopback() || addr.As4()[0] == 0 || addr.As4()[0] >= 224 || seen[ip] {
			return "", errors.New("SNAT pool addresses must be distinct unicast IPv4 addresses")
		}
		seen[ip] = true
	}
	return "pool:" + strings.Join(c.SNATPool, ","), nil
}
