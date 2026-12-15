package promote

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/s0urledd/monad-failover-go/internal/testutil"
)

// What the run shows comes partly from outside it: the snapshot, the uptime
// API, the address services, node.toml. These tests feed each of them values
// a terminal would act on and check that the screen and the run log carry
// plain text only.

// assertPlainText fails when an escape or a bell is left once the tool's own
// colours are taken out.
func assertPlainText(t *testing.T, what, text string) {
	t.Helper()
	if plain := ansi.ReplaceAllString(text, ""); strings.ContainsAny(plain, "\x1b\x07") {
		t.Errorf("control characters reached %s:\n%q", what, plain)
	}
}

func addressService(t *testing.T, address string) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(address + "\n"))
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func TestSnapshotNoteIsPrintedSafely(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	h.ep.Snapshot = strings.Replace(testutil.Snapshot(testutil.SnapshotOpts{}),
		`"network": "testnet"`, `"network": "\u001b[2Jx\u0007`+strings.Repeat("A", 500)+`"`, 1)
	code, out := h.normalRun()
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Could not read a sequence from the Foundation snapshot (snapshot is for '[2Jx"+strings.Repeat("A", 60)+"', not testnet).",
		"Enter the value yourself", "VALIDATOR PROMOTION COMPLETE")
	assertPlainText(t, "the terminal", out)
	assertPlainText(t, "the run log", h.runLog())
}

func TestUptimeReportIsPrintedSafely(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	h.ep.Uptime = `{"success":true,"uptime":{"validator_name":"\u001b[2JEvil","status":"\u001b]0;x\u0007active",` +
		`"uptime_percent":"\u001b[5m99","finalized_count":"1\u001b[2K","timeout_count":"x","last_round":"\u001b[H"}}`
	code, out := h.normalRun()
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "[2JEvil is ]0;xactive on testnet (uptime API).", "Uptime (24h): ?% (? finalized, ? timeout)", "VALIDATOR PROMOTION COMPLETE")
	reject(t, out, "Last round:")
	assertPlainText(t, "the terminal", out)
	assertPlainText(t, "the run log", h.runLog())
}

// The values already in node.toml are shown before the operator replaces or
// keeps them, and nothing has validated them at that point.
func TestCurrentConfigValuesAreShownSafely(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	cfg := strings.NewReplacer(
		`node_name = "fullnode-one"`, `node_name = "full\u001b[2Jnode\u0007"`,
		`beneficiary = "0x0000000000000000000000000000000000000000"`, `beneficiary = "\u001b]0;x\u0007not-an-address"`,
	).Replace(h.read(h.p.NodeToml))
	if err := os.WriteFile(h.p.NodeToml, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := h.run(normalStdin(beneficiary, "", "8"), h.normalOpts())
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "    ]0;xnot-an-address\n", "    full[2Jnode\n", "node_name unchanged: full[2Jnode",
		"node_name    full[2Jnode (kept from node.toml)", "VALIDATOR PROMOTION COMPLETE")
	assertPlainText(t, "the terminal", out)
	assertPlainText(t, "the run log", h.runLog())
}

// A published sequence with nothing above it in range would refuse every
// number the operator can enter. It is not used: the run says so and takes
// the sequence from the operator, as with any unusable snapshot.
func TestImplausibleSnapshotSequenceNeverBlocks(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	h.ep.Snapshot = testutil.Snapshot(testutil.SnapshotOpts{Seq: "9007199254740991"})
	code, out := h.normalRun()
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Could not read a sequence from the Foundation snapshot (snapshot sequence is implausibly large).",
		"Enter the value yourself", "seq_num for this migration: 8 (entered)",
		"snapshot     unavailable (snapshot sequence is implausibly large)", "VALIDATOR PROMOTION COMPLETE")
	reject(t, out, "Suggested for this migration", "Last published sequence", "is not higher than")

	// the largest value that still leaves one above it is a floor like any other
	h2 := newHarness(t)
	h2.healthyEnv()
	h2.ep.Snapshot = testutil.Snapshot(testutil.SnapshotOpts{Seq: "9007199254740990"})
	code, out = h2.normalRun()
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Suggested for this migration: 9007199254740991",
		"seq_num 8 is not higher than the 9007199254740990 already published for this key.")
	h2.assertServicesUntouched()
}

// The address that gets signed is not taken from one service against
// another: answers that differ are no detection, and the operator is asked.
func TestDisagreeingAddressServicesAreNoDetection(t *testing.T) {
	note := "The services asked reported different addresses: 198.51.100.9, " + publicIP + "."

	h := newHarness(t)
	h.healthyEnv()
	h.p.IPURLs = []string{h.ep.IPURL(), addressService(t, "198.51.100.9")}
	code, out := h.run("", Options{KeySourceDir: h.keys})
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Could not detect this server's public IPv4 address.", note, "Input ended while waiting for: public IPv4")
	reject(t, out, "VALIDATOR KEY IMPORT")
	h.assertServicesUntouched()

	h2 := newHarness(t)
	h2.healthyEnv()
	h2.p.IPURLs = []string{h2.ep.IPURL(), addressService(t, "198.51.100.9")}
	code, out = h2.dryRun(h2.keys)
	if code != 0 {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	expect(t, out, "could not detect the public IPv4 address; the run will ask for it, or pass --public-ip", note, "Preflight passed")

	// services that agree are a detection, and one that answers with a
	// private address has no say
	h3 := newHarness(t)
	h3.healthyEnv()
	h3.p.IPURLs = []string{h3.ep.IPURL(), addressService(t, publicIP), addressService(t, "10.0.0.5")}
	code, out = h3.run(normalStdin(beneficiary, nodeName, "8"), Options{KeySourceDir: h3.keys})
	if code != 0 {
		t.Fatalf("agreeing services: exit %d:\n%s", code, out)
	}
	expect(t, out, "Public IP: "+publicIP+" (detected)", "public ip    "+publicIP+" (detected)", "VALIDATOR PROMOTION COMPLETE")
	reject(t, out, "Could not detect", "reported different addresses")
}

// main prints its warnings and then clears the screen for a live run. The
// run says them again once its log is open, above the banner.
func TestNoticesAreRepeatedOnceTheLogIsOpen(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	override := "Environment override in effect: FOUNDATION_MAX_AGE=3600"
	hardening := "Hardening: core dumps could not be disabled: operation not permitted; continuing."
	opt := h.normalOpts()
	opt.Notices = []string{hardening, override}
	code, out := h.run(normalStdin(beneficiary, nodeName, "8"), opt)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "⚠ "+hardening, "⚠ "+override, "VALIDATOR PROMOTION COMPLETE")
	if at, banner := strings.Index(out, override), strings.Index(out, "MONAD VALIDATOR FAILOVER"); at < 0 || banner < at {
		t.Errorf("notices are not above the banner:\n%s", out)
	}
	log := ansi.ReplaceAllString(h.runLog(), "")
	expect(t, log, "⚠ "+hardening, "⚠ "+override)

	// without notices nothing is added
	h2 := newHarness(t)
	h2.healthyEnv()
	if _, out := h2.normalRun(); strings.Contains(out, "Environment override") || strings.Contains(out, "Hardening:") {
		t.Errorf("a notice without a cause:\n%s", out)
	}
}
