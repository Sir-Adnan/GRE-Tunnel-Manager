package nodes

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
)

// reverseEnds builds both ends of a paired reverse tunnel. The Controller
// makes every secret, so neither server waits for the other: the shared
// token, rathole's Noise pair (private key to the entrance, public key to the
// destination) and rathole's TLS certificate (with its key to the entrance).
func reverseEnds(in PairRequest, name string, now time.Time) (control.Reverse, control.Reverse, error) {
	r := control.Reverse{Engine: in.Kind, Name: name, Role: "entrance", Host: in.Entrance.Address, Control: in.ControlPort, Public: in.PublicPort, LocalIP: in.LocalIP, LocalPort: in.LocalPort, Protocol: in.Protocol, Transport: in.Transport, Token: randomID() + randomID()}
	if r.Transport == "" {
		r.Transport = map[string]string{"frp": "tcp", "rathole": "noise", "backhaul": "tcp", "gost": "tcp"}[in.Kind]
	}
	destination := r
	destination.Role = "destination"
	switch in.Kind {
	case "frp":
		r.Mux, r.Group = true, name
		destination.Mux, destination.Group = true, name
	case "rathole":
		if r.Transport == "noise" {
			private, e := ecdh.X25519().GenerateKey(rand.Reader)
			if e != nil {
				return r, destination, e
			}
			r.Key = base64.StdEncoding.EncodeToString(private.Bytes())
			destination.Key = base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
		} else if model.RatholeTLS(r.Transport) {
			certificate, key, e := control.NewRatholeCertificate(name, now)
			if e != nil {
				return r, destination, e
			}
			r.Certificate, r.Key = certificate, key
			destination.Certificate = certificate
		}
	}
	for _, end := range []control.Reverse{r, destination} {
		if (control.NodeSpec{Kind: in.Kind, Reverse: end}).Validate() != nil {
			return r, destination, problem("invalid_request", "Check the addresses, ports, protocol and transport")
		}
	}
	return r, destination, nil
}

// reverseAgents refuses Agents that predate paired Backhaul, GOST and
// rathole; their older vocabulary would reject the task only after the
// Controller had queued it. FRP pairs work with every Agent. The caller
// holds h.mu.
func (h *Hub) reverseAgents(kind string, servers ...NodeChoice) error {
	if kind == "frp" {
		return nil
	}
	for _, c := range servers {
		if c.ID != "local" && !atLeast(h.cache[c.ID].report.Version, control.ReversePairVersion) {
			return problem("agent_outdated", "Update the Agent on both servers to "+control.ReversePairVersion+" or later for paired "+kind+" tunnels")
		}
	}
	return nil
}
