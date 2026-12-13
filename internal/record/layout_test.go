package record

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInspect(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Layout
		fail       bool
	}{
		{"combined", `self_address = "192.0.2.1:8000"`, Layout{false, true}, false},
		{"split", "self_tcp_port = 8000\nself_auth_port = 8001 # auth", Layout{true, false}, false},
		{"split_udp", "self_tcp_port=8000\nself_udp_port=8000", Layout{true, true}, false},
		{"other table", "[other]\nself_tcp_port=123", Layout{false, true}, false},
		{"mixed", "self_address=\"192.0.2.2:8000\"\nself_tcp_port=8000", Layout{}, true},
		{"direct", "self_direct_udp_port=8010", Layout{}, true},
		{"alias", "self_direct_udp_auth_port=8010", Layout{}, true},
		{"encrypted", "self_encrypted_tcp_port=9000", Layout{}, true},
		{"legacyOnly", "self_udp_port=8000", Layout{}, true},
		{"duplicate", "self_tcp_port=8000\nself_tcp_port=8000", Layout{}, true},
		{"auth", "self_auth_port=8080", Layout{}, true},
		{"obsolete", "[other]\ndeterministic_raptorcast_rollout=false", Layout{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "node.toml")
			if err := os.WriteFile(p, []byte("[peer_discovery]\n"+tc.body+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := Inspect(p)
			if (err != nil) != tc.fail || got != tc.want {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
}
