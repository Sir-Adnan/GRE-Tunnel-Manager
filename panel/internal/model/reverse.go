package model

import "slices"

// ReverseEngines run one reverse instance per unit, named gtm-ENGINE-ROLE-NAME.
// The Bash engine keeps the same list in src/core.sh (GTM_REVERSE_ENGINES).
var ReverseEngines = []string{"frp", "rathole", "backhaul", "gost"}

// ReverseIDPattern matches a reverse instance's unit name without anchors.
const ReverseIDPattern = `gtm-(frp|rathole|backhaul|gost)-(entrance|destination)-[a-zA-Z0-9_-]{1,32}`

// GostTransports are the relay transports offered for GOST 3.3.3; each one
// carries TCP and UDP services (UDP over the relay).
var GostTransports = []string{"tcp", "tls", "mtls", "ws", "mws", "wss", "mwss", "grpc", "h2", "kcp", "quic"}

// BackhaulTransports are the transports of the pinned Backhaul release.
var BackhaulTransports = []string{"tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "udp"}

// BackhaulProtocol reports whether a Backhaul transport carries a service
// protocol: udp carries UDP only, tcp can add UDP over the TCP link ("both")
// and every other transport carries TCP only (checked against 0.7.2).
func BackhaulProtocol(transport, protocol string) bool {
	switch {
	case !slices.Contains(BackhaulTransports, transport):
		return false
	case transport == "udp":
		return protocol == "udp"
	case transport == "tcp":
		return protocol == "tcp" || protocol == "both"
	default:
		return protocol == "tcp"
	}
}

// RatholeTransports are the rathole 0.5.0 transports: Noise NK (default),
// plain TCP, plain WebSocket, and TLS or WebSocket over TLS. TLS and WSS need
// the entrance certificate on both servers, so only paired setup makes them.
var RatholeTransports = []string{"noise", "plain", "websocket", "tls", "wss"}

// RatholeTLS reports whether a rathole transport uses a certificate.
func RatholeTLS(transport string) bool { return transport == "tls" || transport == "wss" }
