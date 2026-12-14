package monad

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/s0urledd/monad-failover-go/internal/ui"
)

func fixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../tests/fixtures/signer-v0.16.1.out")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseSignerOutputFixture(t *testing.T) {
	s, warn, err := ParseSignerOutput(fixture(t), "2")
	if err != nil {
		t.Fatal(err)
	}
	if warn != "" {
		t.Errorf("unexpected warning %q", warn)
	}
	if s.Address != "203.0.113.7:8000" || s.AuthPort != "8001" || s.Seq != "2" ||
		!strings.HasPrefix(s.Sig, "15e06d24aebe") || len(s.Sig) != 130 {
		t.Errorf("parsed %+v", s)
	}
}

func TestParseSignerOutputDrift(t *testing.T) {
	out := fixture(t)
	var f *ui.Fatal
	// lower than requested: hard stop
	if _, _, err := ParseSignerOutput(out, "3"); !errors.As(err, &f) || !strings.Contains(f.Msg, "lower than the requested 3") {
		t.Errorf("lower seq: %v", err)
	}
	// higher than requested: warning, continue
	if _, warn, err := ParseSignerOutput(out, "1"); err != nil || !strings.Contains(warn, "Signer emitted seq 2 (requested 1)") {
		t.Errorf("higher seq: %v %q", err, warn)
	}
}

func TestParseSignerOutputRefusals(t *testing.T) {
	out := fixture(t)
	var f *ui.Fatal
	cases := []struct {
		name string
		out  string
		want string
	}{
		{"tcp/udp differ", strings.Replace(out, "self_udp_port = 8000", "self_udp_port = 8002", 1), "different TCP and UDP ports (8000 / 8002)"},
		{"missing udp", strings.Replace(out, "self_udp_port = 8000\n", "", 1), "unusable self_udp_port"},
		{"missing auth", strings.Replace(out, "self_auth_port = 8001\n", "", 1), "unusable self_auth_port"},
		{"address with port", strings.Replace(out, `"203.0.113.7"`, `"203.0.113.7:8000"`, 1), "not a plain IPv4 address"},
		{"missing sig", dropLine(out, "self_name_record_sig"), "self_name_record_sig"},
		{"missing seq", dropLine(out, "self_record_seq_num"), "self_record_seq_num"},
		// the output is a closed set: the signature covers whatever is printed
		{"unknown field", out + "self_record_revision = 1\n", "does not write to node.toml: self_record_revision."},
		{"direct udp", out + "self_direct_udp_auth_port = 8002\n", "does not write to node.toml: self_direct_udp_auth_port."},
		{"no spaces", out + "self_encrypted_tcp_port=9000\n", "does not write to node.toml: self_encrypted_tcp_port."},
		{"free text", out + "warning: something\n", "does not write to node.toml: a line that is not a field."},
		{"unreadable keystore", "Unable to read private key from keystore file: InvalidPassword\n", "could not open the staged SECP keystore"},
		{"empty", "", "not a plain IPv4 address"},
	}
	for _, tc := range cases {
		_, _, err := ParseSignerOutput(tc.out, "2")
		if !errors.As(err, &f) || !strings.Contains(f.Msg, tc.want) {
			t.Errorf("%s: got %v, want message containing %q", tc.name, err, tc.want)
		}
	}
}

func TestSignerMalformedFieldsRefused(t *testing.T) {
	out := fixture(t)
	for _, bad := range []string{
		strings.Replace(out, quoted(func() string { l, _ := signerLine(out, "self_name_record_sig"); return l }()), "not-a-signature", 1),
		strings.Replace(out, "self_record_seq_num = 2", "self_record_seq_num = 18446744073709551616", 1),
		out + "\nself_record_seq_num = 2\n",
	} {
		if _, _, err := ParseSignerOutput(bad, "2"); err == nil {
			t.Fatal("malformed signer output accepted")
		}
	}
}

func TestParseEndpointWithoutLegacyUDP(t *testing.T) {
	out := strings.Replace(fixture(t), "self_udp_port = 8000\n", "", 1)
	if _, _, err := ParseEndpoint(out, "2", false); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"self_udp_port", "self_direct_udp_port", "self_direct_udp_auth_port", "self_encrypted_tcp_port"} {
		if _, _, err := ParseEndpoint(out+"\n"+key+" = 8000\n", "2", false); err == nil {
			t.Errorf("accepted unexpected %s", key)
		}
	}
}

func dropLine(out, key string) string {
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, key) {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}

// The print shape of sign-name-record.rs at tag v0.17.0 for the published
// layout: no --udp-port given, so no self_udp_port line.
func TestParseEndpointSplitWithoutUDP(t *testing.T) {
	b, err := os.ReadFile("../../tests/fixtures/signer-v0.17.0-split.out")
	if err != nil {
		t.Fatal(err)
	}
	s, warn, err := ParseEndpoint(string(b), "2", false)
	if err != nil || warn != "" || s.Address != "203.0.113.7:8000" || s.AuthPort != "8001" || s.Seq != "2" || len(s.Sig) != 130 {
		t.Fatalf("%+v %q %v", s, warn, err)
	}
	// the same output is refused when the layout says a UDP port was signed,
	// and a UDP line is refused when it says none was
	if _, _, err := ParseEndpoint(string(b), "2", true); err == nil {
		t.Fatal("missing self_udp_port accepted for a layout that signs it")
	}
	if _, _, err := ParseEndpoint(string(b)+"self_udp_port = 8000\n", "2", false); err == nil {
		t.Fatal("self_udp_port accepted for a layout without it")
	}
}
