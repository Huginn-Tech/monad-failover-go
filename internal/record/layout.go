// Package record describes the standard endpoint layouts supported by the
// manual signer. A missing legacy UDP port is distinct from UDP on TCP's port.
package record

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/s0urledd/monad-failover-go/internal/safefile"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// Layout is how node.toml states the node's own endpoint, which decides
// what the signer must be asked to sign: the node rebuilds the record from
// these keys at start and compares it with self_name_record_sig.
type Layout struct {
	Split     bool // self_address holds the IP only; self_tcp_port holds the port
	LegacyUDP bool // the record carries the non-authenticated UDP port
}

// String names the layout for the plan.
func (l Layout) String() string {
	form := `combined (self_address = "IP:8000")`
	if l.Split {
		form = `split (self_address = "IP", self_tcp_port = 8000)`
	}
	if l.LegacyUDP {
		return form + ", legacy UDP port signed"
	}
	return form + ", no legacy UDP port"
}

var field = regexp.MustCompile(`^\s*["']?([a-zA-Z0-9_]+)["']?\s*=`)

const supported = `Supported: self_address = "IP:8000", or self_address = "IP" with self_tcp_port = 8000; self_auth_port = 8001; no direct UDP or encrypted TCP port.`

// Inspect accepts the flat Monad templates only. Never silently carry an
// optional endpoint into a record that was signed without it. Every refusal
// names the file and what is supported; a value it quotes from the file is
// made printable first, since the refusal is shown before anything else
// has checked the config.
func Inspect(path string) (Layout, error) {
	// The live node.toml belongs to the monad account: no symlink is
	// followed to it and no more than a small regular file is read. A file
	// that cannot be read is not a layout question, and is said as such.
	b, err := safefile.Read(path)
	if err != nil {
		return Layout{}, fmt.Errorf("node.toml cannot be read: %w", err)
	}
	l, err := inspect(b)
	if err != nil {
		return Layout{}, fmt.Errorf("%s [peer_discovery]: %s. %s", path, err, supported)
	}
	return l, nil
}

func inspect(b []byte) (Layout, error) {
	peer, seen := false, false
	fields := map[string]string{}
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if strings.HasPrefix(line, "[") {
			// The same exact match the config editor uses, so a header this
			// reads is one the later edits can also find.
			peer = line == "[peer_discovery]"
			seen = seen || peer
			continue
		}
		m := field.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		k := m[1]
		if !peer || !strings.HasPrefix(k, "self_") {
			continue
		}
		if _, ok := fields[k]; ok {
			return Layout{}, fmt.Errorf("%s appears more than once", ui.Printable(k))
		}
		if !strings.HasPrefix(line, k) {
			return Layout{}, fmt.Errorf("quoted key %s is not supported", ui.Printable(k))
		}
		fields[k] = strings.TrimSpace(strings.SplitN(line, "=", 2)[1])
	}
	if !seen {
		return Layout{}, fmt.Errorf("table not found")
	}
	if _, ok := fields["self_address"]; !ok {
		return Layout{}, fmt.Errorf("self_address not found")
	}
	for _, k := range []string{"self_direct_udp_port", "self_direct_udp_auth_port", "self_encrypted_tcp_port"} {
		if _, ok := fields[k]; ok {
			return Layout{}, fmt.Errorf("%s is set, and this tool does not sign that port", k)
		}
	}
	if auth, ok := fields["self_auth_port"]; ok && auth != "8001" {
		return Layout{}, fmt.Errorf("self_auth_port is %s, expected 8001", ui.Printable(auth))
	}
	tcp, split := fields["self_tcp_port"]
	udp, legacy := fields["self_udp_port"]
	addr := strings.Trim(fields["self_address"], `"'`)
	if split {
		switch {
		case tcp != "8000":
			return Layout{}, fmt.Errorf("self_tcp_port is %s, expected 8000", ui.Printable(tcp))
		case legacy && udp != "8000":
			return Layout{}, fmt.Errorf("self_udp_port is %s, expected 8000", ui.Printable(udp))
		case strings.Contains(addr, ":"):
			return Layout{}, fmt.Errorf("self_address carries a port while self_tcp_port is also set")
		}
		return Layout{true, legacy}, nil
	}
	if legacy {
		return Layout{}, fmt.Errorf("self_udp_port is set without self_tcp_port")
	}
	if _, port, ok := strings.Cut(addr, ":"); ok && port != "8000" && port != "<PORT>" {
		return Layout{}, fmt.Errorf("self_address port is %s, expected 8000", ui.Printable(port))
	}
	return Layout{LegacyUDP: true}, nil
}
