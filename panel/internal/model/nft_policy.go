package model

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var errNFTPolicy = errors.New("invalid nftables destination policy")

// The role follows the destination during edits, independently of maintenance.
// Only opt-ins use v6. Ordinary and maintenance-only records keep v1 and v5.
func (c Connection) nftPolicy(states string) (string, error) {
	var roles strings.Builder
	for _, t := range c.Targets {
		if t.Backup {
			roles.WriteByte('b')
		} else {
			roles.WriteByte('p')
		}
	}
	ttl := c.StickySeconds
	capacity := ""
	if c.StickyCapacity != 0 {
		if ttl == 0 {
			return "", errNFTPolicy
		}
		switch c.StickyCapacity {
		case 8192, 32768, 65536, 262144:
			capacity = ";cap=" + strconv.Itoa(c.StickyCapacity)
		case 131072: // Default is implicit, preserving the original v6 record.
		default:
			return "", errNFTPolicy
		}
	}
	extra, err := c.poolOptions()
	if err != nil {
		return "", err
	}
	if ttl == 0 && extra == "" && !strings.Contains(roles.String(), "b") {
		return "", nil
	}
	if c.Engine != "nftables" || len(c.Targets) < 2 || !strings.Contains(roles.String(), "p") {
		return "", errNFTPolicy
	}
	if ttl != 0 && (ttl < 5 || ttl > 604800 || (c.Strategy != "random" && c.Strategy != "roundrobin")) {
		return "", errNFTPolicy
	}
	for _, t := range c.Targets {
		if t.IsHost() {
			return "", errors.New("nftables destination policy requires literal addresses")
		}
	}
	if states == "" {
		states = strings.Repeat("a", len(c.Targets))
	}
	return "states=" + states + ";roles=" + roles.String() + ";ttl=" + strconv.Itoa(ttl) + capacity + extra, nil
}

func (c *Connection) parseNFTPolicy(raw string) error {
	parts := strings.Split(raw, ";")
	for len(parts) > 3 && !strings.HasPrefix(parts[len(parts)-1], "cap=") {
		last := parts[len(parts)-1]
		parts = parts[:len(parts)-1]
		key, value, ok := strings.Cut(last, "=")
		if !ok {
			return errNFTPolicy
		}
		switch key {
		case "seed":
			seed, e := strconv.ParseUint(value, 10, 32)
			if e != nil {
				return errNFTPolicy
			}
			c.HashSeed = uint32(seed)
		case "swap":
			n, e := strconv.Atoi(value)
			if e != nil {
				return errNFTPolicy
			}
			c.HashSwap = n
		case "return":
			i, at, ok := strings.Cut(value, ":")
			n, e := strconv.Atoi(i)
			due, e2 := strconv.ParseInt(at, 10, 64)
			if !ok || e != nil || e2 != nil || n < 0 || n >= len(c.Targets) {
				return errNFTPolicy
			}
			c.Targets[n].ReturnAt = due
		default:
			return errNFTPolicy
		}
	}
	if len(parts) == 4 {
		n, err := strconv.Atoi(strings.TrimPrefix(parts[3], "cap="))
		if err != nil {
			return errNFTPolicy
		}
		c.StickyCapacity = n
		parts = parts[:3]
	}
	if len(parts) != 3 {
		return errNFTPolicy
	}
	if parts[0] != "states="+strings.Repeat("a", len(c.Targets)) {
		if err := parseMaintenance(c.Targets, parts[0]); err != nil {
			return err
		}
	}
	roles, ok := strings.CutPrefix(parts[1], "roles=")
	if !ok || len(roles) != len(c.Targets) {
		return errNFTPolicy
	}
	for i := range c.Targets {
		c.Targets[i].Backup = roles[i] == 'b'
	}
	ttl, err := strconv.Atoi(strings.TrimPrefix(parts[2], "ttl="))
	if err != nil {
		return errNFTPolicy
	}
	c.StickySeconds = ttl
	states, err := MaintenanceStates(c.Targets)
	if err != nil {
		return err
	}
	if canonical, err := c.nftPolicy(states); err != nil || canonical != raw {
		return errNFTPolicy
	}
	return nil
}

// A partial rotation exchanges corresponding slots of the two half maps.
// The saved value is absolute, making repeated edits and rollback lossless.
func (c Connection) poolOptions() (string, error) {
	extra := ""
	stable := c.Strategy == "stable" || c.Strategy == "stable64"
	if c.HashSeed != 0 {
		if !stable && c.Strategy != "source" {
			return "", errNFTPolicy
		}
		extra = fmt.Sprintf(";seed=%d", c.HashSeed)
	}
	if c.HashSwap != 0 {
		if !stable || c.HashSwap < 1 || c.HashSwap > 2048 {
			return "", errNFTPolicy
		}
		extra += fmt.Sprintf(";swap=%d", c.HashSwap)
	}
	scheduled := false
	for i, t := range c.Targets {
		if t.ReturnAt == 0 {
			continue
		}
		if scheduled || c.Group != "" || t.Maintenance != "drain" || t.ReturnAt < 1000000000 || t.ReturnAt > 9999999999 || c.Protocol == "udp" || t.PortLast > t.Port {
			return "", errNFTPolicy
		}
		scheduled = true
		extra += fmt.Sprintf(";return=%d:%d", i, t.ReturnAt)
	}
	return extra, nil
}
