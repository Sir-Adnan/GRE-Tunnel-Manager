package model

// Profiles describe this manager's adapters, independently of Node protocol
// capabilities and independently of what an engine can do with arbitrary config.
type EngineProfile struct {
	ID            string   `json:"id"`
	VersionPolicy string   `json:"version_policy"`
	Validation    string   `json:"validation"`
	Features      []string `json:"features"`
	Limitations   []string `json:"limitations"`
}

func EngineProfiles() []EngineProfile {
	return []EngineProfile{
		{ID: "haproxy", VersionPolicy: "HAProxy 2.4+ / 3.x; native preflight required", Validation: "native", Features: []string{"tcp_passthrough", "weighted_balancing", "tcp_health", "http_health", "checked_failover", "proxy_send", "graceful_reload", "source_affinity", "sni_routing", "http_routing", "https_termination"}, Limitations: []string{"no_udp", "bounded_routing", "local_management"}},
		{ID: "realm", VersionPolicy: "Pinned 2.9.6; extended profiles require exact version", Validation: "schema", Features: []string{"tcp_udp", "weighted_balancing", "network_timeouts", "proxy_both", "ws_profile", "mptcp_profile"}, Limitations: []string{"no_active_checks", "no_native_tls", "local_management"}},
		{ID: "nftables", VersionPolicy: "Distribution package; kernel/native preflight required", Validation: "native", Features: []string{"kernel_dnat", "weighted_random", "incremental_balancing", "source_hash", "source_policy", "mss_clamp"}, Limitations: []string{"no_active_checks", "owned_rules_only", "local_management"}},
		{ID: "iptables", VersionPolicy: "Distribution package; kernel/native preflight required", Validation: "native", Features: []string{"kernel_dnat", "weighted_random", "source_policy", "mss_clamp"}, Limitations: []string{"no_active_checks", "owned_rules_only", "local_management"}},
		{ID: "frp", VersionPolicy: "Pinned 0.72.1; frpc and frps versions must match", Validation: "native", Features: []string{"reverse", "tcp_udp", "ws_quic", "kcp_transport", "wss_gateway", "leased_pair"}, Limitations: []string{"pair_subset"}},
		{ID: "rathole", VersionPolicy: "Pinned 0.5.0", Validation: "schema_startup", Features: []string{"reverse", "tcp_udp", "noise_nk", "plain_tcp"}, Limitations: []string{"local_management", "no_other_transports"}},
		{ID: "backhaul", VersionPolicy: "Pinned 0.7.2", Validation: "schema_startup", Features: []string{"reverse", "tcp_udp", "tcp_mux", "ws_wss", "udp_transport"}, Limitations: []string{"local_management", "ipv4_target"}},
		{ID: "gost", VersionPolicy: "Pinned 3.3.3", Validation: "schema_startup", Features: []string{"reverse", "tcp_udp", "ws_wss", "grpc_h2", "kcp_quic", "relay_mux"}, Limitations: []string{"local_management", "relay_token"}},
	}
}
