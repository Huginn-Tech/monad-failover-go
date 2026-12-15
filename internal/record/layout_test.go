package record

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspect(t *testing.T) {
	const addr = "self_address = \"192.0.2.1\"\n"
	for _, tc := range []struct {
		name, body string
		want       Layout
		fail       string // substring of the refusal, "" when accepted
	}{
		{"combined", "[peer_discovery]\nself_address = \"192.0.2.1:8000\"", Layout{false, true}, ""},
		{"combined placeholder", "[peer_discovery]\nself_address = \"<IP>:<PORT>\" # IP Address and Port", Layout{false, true}, ""},
		{"split", "[peer_discovery]\n" + addr + "self_tcp_port = 8000\nself_auth_port = 8001 # auth", Layout{true, false}, ""},
		{"split placeholder", "[peer_discovery]\nself_address = \"<IP>\"\nself_tcp_port = 8000", Layout{true, false}, ""},
		{"split_udp", "[peer_discovery]\n" + addr + "self_tcp_port=8000\nself_udp_port=8000", Layout{true, true}, ""},
		{"crlf", "[peer_discovery]\r\n" + "self_address = \"192.0.2.1\"\r\nself_tcp_port = 8000\r", Layout{true, false}, ""},
		{"header comment", "  [peer_discovery] # own endpoint\n" + addr + "self_tcp_port = 8000", Layout{true, false}, ""},
		{"self keys elsewhere", "[other]\nself_tcp_port=123\n[peer_discovery]\nself_address = \"192.0.2.1:8000\"\n[peer_discovery.x]\nself_udp_port = 9", Layout{false, true}, ""},
		{"bootstrap peers ignored", "[peer_discovery]\n" + addr + "self_tcp_port = 8000\n[[bootstrap.peers]]\naddress = \"192.0.2.9:8000\"\nauth_port = 8001", Layout{true, false}, ""},
		// a key Monad 0.16.x accepts and 0.17.0 removed is none of this tool's business
		{"old rollout key", "deterministic_raptorcast_rollout = false\n[peer_discovery]\nself_address = \"192.0.2.1:8000\"", Layout{false, true}, ""},

		{"no table", "self_address = \"192.0.2.1:8000\"", Layout{}, "table not found"},
		{"spaced header", "[ peer_discovery ]\n" + addr, Layout{}, "table not found"},
		{"inline table", "peer_discovery = { self_address = \"192.0.2.1:8000\" }", Layout{}, "table not found"},
		{"no address", "[peer_discovery]\nself_tcp_port = 8000", Layout{}, "self_address not found"},
		{"mixed", "[peer_discovery]\nself_address=\"192.0.2.2:8000\"\nself_tcp_port=8000", Layout{}, "carries a port while self_tcp_port"},
		{"direct", "[peer_discovery]\n" + addr + "self_direct_udp_port=8010", Layout{}, "does not sign that port"},
		{"alias", "[peer_discovery]\n" + addr + "self_direct_udp_auth_port=8010", Layout{}, "does not sign that port"},
		{"encrypted", "[peer_discovery]\n" + addr + "self_encrypted_tcp_port=9000", Layout{}, "does not sign that port"},
		{"legacyOnly", "[peer_discovery]\n" + addr + "self_udp_port=8000", Layout{}, "without self_tcp_port"},
		{"duplicate", "[peer_discovery]\n" + addr + "self_tcp_port=8000\nself_tcp_port=8000", Layout{}, "more than once"},
		{"auth", "[peer_discovery]\n" + addr + "self_auth_port=8080", Layout{}, "self_auth_port is 8080, expected 8001"},
		{"tcp port", "[peer_discovery]\n" + addr + "self_tcp_port=9000", Layout{}, "self_tcp_port is 9000, expected 8000"},
		{"combined port", "[peer_discovery]\nself_address = \"192.0.2.1:9000\"", Layout{}, "self_address port is 9000, expected 8000"},
		{"quoted key", "[peer_discovery]\n" + addr + "\"self_tcp_port\" = 8000", Layout{}, "quoted key"},

		// a refusal quotes the file: no escape sequence, no endless value
		{"escape in auth port", "[peer_discovery]\n" + addr + "self_auth_port = \x1b[2J9", Layout{}, "self_auth_port is [2J9, expected 8001"},
		{"escape in tcp port", "[peer_discovery]\n" + addr + "self_tcp_port = 9\x1b]0;x\x07", Layout{}, "self_tcp_port is 9]0;x, expected 8000"},
		{"escape in udp port", "[peer_discovery]\n" + addr + "self_tcp_port = 8000\nself_udp_port = \x1b[1m7", Layout{}, "self_udp_port is [1m7, expected 8000"},
		{"escape in address port", "[peer_discovery]\nself_address = \"192.0.2.1:\x1b[31m9000\"", Layout{}, "self_address port is [31m9000, expected 8000"},
		{"endless port", "[peer_discovery]\n" + addr + "self_tcp_port = " + strings.Repeat("9", 500), Layout{}, "self_tcp_port is " + strings.Repeat("9", 64) + ", expected 8000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "node.toml")
			if err := os.WriteFile(p, []byte(tc.body+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := Inspect(p)
			if tc.fail == "" {
				if err != nil || got != tc.want {
					t.Fatalf("%+v %v", got, err)
				}
				return
			}
			// every refusal names the file, the table and what is supported
			if err == nil || !strings.Contains(err.Error(), tc.fail) || !strings.Contains(err.Error(), p+" [peer_discovery]: ") || !strings.Contains(err.Error(), "Supported: ") {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
}

func TestLayoutString(t *testing.T) {
	if got := (Layout{true, false}).String(); got != `split (self_address = "IP", self_tcp_port = 8000), no legacy UDP port` {
		t.Fatal(got)
	}
	if got := (Layout{false, true}).String(); got != `combined (self_address = "IP:8000"), legacy UDP port signed` {
		t.Fatal(got)
	}
}
