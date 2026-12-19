package model

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// DrainWindow is a single, bounded maintenance interval on a named group.
// The target index is safe because the ordered list is frozen during a window.
type DrainWindow struct {
	Index int   `json:"index"`
	Start int64 `json:"start"`
	End   int64 `json:"end"`
}

var GroupName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
var errGroup = errors.New("invalid destination group or drain window")

func (c Connection) groupField() (string, error) {
	if c.Group == "" && c.Window == nil {
		return "", nil
	}
	if c.Engine != "nftables" || !GroupName.MatchString(c.Group) || len(c.Targets) < 2 || (c.PortMode != "" && c.PortMode != "fixed") {
		return "", errGroup
	}
	for _, t := range c.Targets {
		if t.IsHost() || (t.PortLast != 0 && t.PortLast != t.Port) {
			return "", errGroup
		}
	}
	w := c.Window
	if w == nil {
		return c.Group, nil
	}
	if w.Index < 0 || w.Index >= len(c.Targets) || w.Start < 1000000000 || w.Start > 9999999999 || w.End > 9999999999 || w.End < w.Start+60 || w.End > w.Start+604800 || c.Targets[w.Index].Maintenance == "off" {
		return "", errGroup
	}
	for i, t := range c.Targets {
		if i != w.Index && t.Maintenance == "" {
			return fmt.Sprintf("%s@%d:%d:%d", c.Group, w.Index, w.Start, w.End), nil
		}
	}
	return "", errGroup
}

func (c *Connection) parseGroup(field string) error {
	name, raw, ok := strings.Cut(field, "@")
	if !GroupName.MatchString(name) {
		return errGroup
	}
	c.Group = name
	if !ok {
		return nil
	}
	p := strings.Split(raw, ":")
	if len(p) != 3 {
		return errGroup
	}
	index, e := strconv.Atoi(p[0])
	start, e1 := strconv.ParseInt(p[1], 10, 64)
	end, e2 := strconv.ParseInt(p[2], 10, 64)
	if e != nil || e1 != nil || e2 != nil {
		return errGroup
	}
	c.Window = &DrainWindow{index, start, end}
	if encoded, err := c.groupField(); err != nil || encoded != field {
		return errGroup
	}
	return nil
}
