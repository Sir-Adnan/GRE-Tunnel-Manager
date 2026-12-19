package model

import (
	"errors"
	"strings"
)

// MaintenanceStates encodes the target's state alongside the ordered TSV
// endpoints. The API keeps it on the target, so it follows drag and drop.
func MaintenanceStates(targets []Target) (string, error) {
	var states strings.Builder
	host := false
	for _, t := range targets {
		host = host || t.IsHost()
		switch t.Maintenance {
		case "":
			states.WriteByte('a')
		case "drain":
			states.WriteByte('d')
		case "off":
			states.WriteByte('o')
		default:
			return "", errors.New("invalid destination maintenance state")
		}
	}
	s := states.String()
	if !strings.ContainsAny(s, "do") {
		return "", nil
	}
	if host {
		return "", errors.New("destination maintenance requires literal addresses")
	}
	if !strings.Contains(s, "a") {
		return "", errors.New("keep at least one destination active")
	}
	return s, nil
}

func parseMaintenance(targets []Target, raw string) error {
	states, ok := strings.CutPrefix(raw, "states=")
	if ok && len(states) == len(targets) {
		for i := range targets {
			switch states[i] {
			case 'd':
				targets[i].Maintenance = "drain"
			case 'o':
				targets[i].Maintenance = "off"
			}
		}
		if encoded, err := MaintenanceStates(targets); err == nil && encoded == states {
			return nil
		}
	}
	return errors.New("invalid destination maintenance state")
}
