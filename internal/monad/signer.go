package monad

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/s0urledd/monad-failover-go/internal/netinfo"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// Signed is what the signer emitted, checked and assembled for node.toml.
// The signature is bound to the values the signer EMITS, so its output is
// the single source of truth for every patched field.
type Signed struct {
	Address  string // "ip:port", node.toml's combined form
	AuthPort string
	Seq      string
	Sig      string
}

var seqRe = regexp.MustCompile(`^[0-9]+$`)
var signatureRe = regexp.MustCompile(`^[0-9a-fA-F]{130}$`)

func signerLine(out, key string) (string, bool) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key+" ") {
			return line, true
		}
	}
	return "", false
}

func quoted(line string) string {
	parts := strings.Split(line, `"`)
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

func lastField(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

// ParseSignerOutput reads the signer's print format with the legacy UDP
// port, as Monad 0.16.x and 0.17.0 emit it for --udp-port.
func ParseSignerOutput(out string, requested string) (Signed, string, error) {
	return ParseEndpoint(out, requested, true)
}

// signedFields is everything the tool asks the signer to sign. The
// signature covers every field the signer prints, and the node rebuilds
// the record from node.toml at start: a printed field this tool does not
// write would make that check fail after the old validator is stopped. So
// the output is a closed set, and anything else stops the run here.
var signedFields = map[string]bool{
	"self_address": true, "self_tcp_port": true, "self_udp_port": true, "self_auth_port": true,
	"self_record_seq_num": true, "self_name_record_sig": true,
}

// ParseEndpoint reads the signer format of Monad 0.16.x and 0.17.0 (one
// field per line, bare IP in self_address, separate port lines) and refuses
// anything that cannot be written to node.toml unambiguously. legacyUDP
// says whether --udp-port was passed. requested is the sequence passed to
// the signer; a lower emitted value is a hard stop, a higher one a warning
// the caller prints.
func ParseEndpoint(out, requested string, legacyUDP bool) (Signed, string, error) {
	// The signer reports an unreadable keystore on stdout and still exits 0.
	if strings.Contains(out, "Unable to read private key") {
		return Signed{}, "", ui.Die("monad-sign-name-record could not open the staged SECP keystore.",
			"Check that KEYSTORE_PASSWORD is the one this node's keystores use, then re-run.",
			"Nothing has been written.")
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, _, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !found || !signedFields[key] {
			// What is quoted is the signer's own output: printable and short.
			shown := ui.Printable(key)
			if !found || shown == "" || strings.ContainsAny(key, " \t") {
				shown = "a line that is not a field"
			}
			return Signed{}, "", ui.Die("The signer printed something this version does not write to node.toml: "+shown+".",
				"The signature covers it, so the node would refuse the config at start.",
				"Nothing has been written. Check the installed Monad version against the README.")
		}
	}
	var s Signed
	for _, key := range []string{"self_address", "self_tcp_port", "self_udp_port", "self_auth_port", "self_record_seq_num", "self_name_record_sig"} {
		count := 0
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), key+" ") {
				count++
			}
		}
		if count > 1 {
			return s, "", ui.Die("Duplicate signer field: " + key)
		}
	}
	get := func(key string) string {
		l, _ := signerLine(out, key)
		return l
	}
	ip := quoted(get("self_address"))
	tcp := lastField(get("self_tcp_port"))
	udp := lastField(get("self_udp_port"))
	auth := lastField(get("self_auth_port"))
	s.Sig = quoted(get("self_name_record_sig"))
	s.Seq = lastField(get("self_record_seq_num"))

	if !netinfo.ValidIPv4(ip) {
		return s, "", ui.Die("Signer emitted self_address='"+ui.Printable(ip)+"', which is not a plain IPv4 address.",
			"Nothing has been written. Check the installed monad version and re-run.")
	}
	if !netinfo.ValidPort(tcp) {
		return s, "", ui.Die("Signer emitted an unusable self_tcp_port ('" + ui.Printable(tcp) + "'). Nothing written.")
	}
	if !legacyUDP {
		if _, ok := signerLine(out, "self_udp_port"); ok {
			return s, "", ui.Die("Unexpected self_udp_port in signer output")
		}
	} else if !netinfo.ValidPort(udp) {
		return s, "", ui.Die("Signer emitted an unusable self_udp_port ('" + ui.Printable(udp) + "'). Nothing written.")
	}
	if !netinfo.ValidPort(auth) {
		return s, "", ui.Die("Signer emitted an unusable self_auth_port ('" + ui.Printable(auth) + "'). Nothing written.")
	}
	// node.toml holds a single port inside self_address, so the two must
	// agree; otherwise writing the combined form would silently drop one.
	if legacyUDP && tcp != udp {
		return s, "", ui.Die("Signer emitted different TCP and UDP ports ("+tcp+" / "+udp+").",
			"self_address carries one port, so this cannot be written unambiguously.",
			"Nothing has been changed.")
	}
	s.Address = ip + ":" + tcp
	s.AuthPort = auth
	if !signatureRe.MatchString(s.Sig) {
		return s, "", ui.Die("Failed to parse self_name_record_sig from signer output")
	}
	if !seqRe.MatchString(s.Seq) {
		return s, "", ui.Die("Failed to parse self_record_seq_num from signer output")
	}

	// Emitting LESS than requested would re-create the stale-seq ghost-node
	// failure: hard stop. More (a +1 style version) is monotonic-safe.
	got, gotErr := strconv.ParseUint(s.Seq, 10, 64)
	want, wantErr := strconv.ParseUint(requested, 10, 64)
	if gotErr != nil || wantErr != nil {
		return s, "", ui.Die("Signer sequence is outside uint64 range")
	}
	warning := ""
	switch {
	case got < want:
		return s, "", ui.Die("Signer emitted seq "+s.Seq+", lower than the requested "+requested+".",
			"A stale seq would be rejected by peers. Check the monad version",
			"and re-run; nothing has been written.")
	case got != want:
		warning = "Signer emitted seq " + s.Seq + " (requested " + requested + ") — this monad version increments it."
	}
	return s, warning, nil
}
