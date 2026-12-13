// Package record describes the standard endpoint layouts supported by the
// manual signer. A missing legacy UDP port is distinct from UDP on TCP's port.
package record

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

type Layout struct {
	Split     bool
	LegacyUDP bool
}

var field = regexp.MustCompile(`^\s*["']?([a-zA-Z0-9_]+)["']?\s*=`)

// Inspect accepts the flat Monad templates only. Never silently carry an
// optional endpoint into a record that was signed without it.
func Inspect(path string) (Layout, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Layout{}, err
	}
	peer := false
	fields := map[string]string{}
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if strings.HasPrefix(line, "[") {
			peer = strings.TrimSpace(strings.Trim(line, "[]")) == "peer_discovery"
			continue
		}
		m := field.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		k := m[1]
		if k == "deterministic_raptorcast_rollout" {
			return Layout{}, fmt.Errorf("obsolete %s setting: review the Monad upgrade guide before migration", k)
		}
		if !peer || !strings.HasPrefix(k, "self_") {
			continue
		}
		if _, ok := fields[k]; ok {
			return Layout{}, fmt.Errorf("duplicate peer_discovery.%s", k)
		}
		if !strings.HasPrefix(line, k) {
			return Layout{}, fmt.Errorf("unsupported quoted peer_discovery key %s", k)
		}
		fields[k] = strings.TrimSpace(strings.SplitN(line, "=", 2)[1])
	}
	for _, k := range []string{"self_direct_udp_port", "self_direct_udp_auth_port", "self_encrypted_tcp_port"} {
		if _, ok := fields[k]; ok {
			return Layout{}, fmt.Errorf("unsupported %s: refusing to sign a partial endpoint", k)
		}
	}
	if auth, ok := fields["self_auth_port"]; ok && auth != "8001" {
		return Layout{}, fmt.Errorf("expected self_auth_port = 8001")
	}
	tcp, split := fields["self_tcp_port"]
	udp, legacy := fields["self_udp_port"]
	addr := strings.Trim(fields["self_address"], `"'`)
	if split {
		if tcp != "8000" || legacy && udp != "8000" || strings.Contains(addr, ":") {
			return Layout{}, fmt.Errorf("mixed or nonstandard peer_discovery ports")
		}
		return Layout{true, legacy}, nil
	}
	if legacy {
		return Layout{}, fmt.Errorf("self_udp_port requires self_tcp_port")
	}
	if _, port, ok := strings.Cut(addr, ":"); ok && port != "8000" && port != "<PORT>" {
		return Layout{}, fmt.Errorf("nonstandard self_address port")
	}
	return Layout{LegacyUDP: true}, nil
}
