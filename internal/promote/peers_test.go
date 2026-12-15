package promote

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/s0urledd/monad-failover-go/internal/place"
)

// startedAgo is what the systemctl mock reports as the units' start time:
// microseconds since boot, `ago` before now.
func startedAgo(t *testing.T, ago time.Duration) string {
	t.Helper()
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Skip("no /proc/uptime on this host")
	}
	first, _, _ := strings.Cut(strings.TrimSpace(string(raw)), " ")
	up, err := strconv.ParseFloat(first, 64)
	if err != nil {
		t.Fatal(err)
	}
	usec := int64(up*1e6) - ago.Microseconds()
	if usec <= 0 {
		t.Skip("host booted less than " + ago.String() + " ago")
	}
	return strconv.FormatInt(usec, 10)
}

func TestFreshlyStartedNodeIsWarnedBeforeMigrating(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	code, out := h.dryRun(h.keys)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	reject(t, out, "monad-bft started")

	t.Setenv("MOCK_ACTIVE_USEC", startedAgo(t, 20*time.Second))
	code, out = h.dryRun(h.keys)
	if code != 0 {
		t.Fatalf("a fresh start must warn, not fail: exit %d:\n%s", code, out)
	}
	expect(t, out, "monad-bft started less than a minute ago.", "Let it run for 15 minutes before migrating.", "Preflight passed")

	code, out = h.run(beneficiary+"\n"+nodeName+"\n8\nn\n", h.normalOpts())
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "monad-bft started less than a minute ago.", "Plan rejected")
	h.assertServicesUntouched()
}

func TestUnansweredPeersEndTheWaitWithTheReason(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	peers := filepath.Join(h.p.ConfigDir, "peers.toml")
	os.WriteFile(peers, []byte("[[peers]]\n"), 0o644)
	journal := filepath.Join(h.root, "journal")
	os.WriteFile(journal, []byte(strings.Repeat(`{"fields":{"message":"sending ping request"}}`+"\n", 12)), 0o644)
	t.Setenv("MOCK_JOURNAL", journal)
	t.Setenv("MOCK_ACTIVE_USEC", startedAgo(t, 45*time.Second))
	t.Setenv("MOCK_STATUS_AFTER", "1")
	t.Setenv("MOCK_STATUS", "syncing")

	code, out := h.normalRun()
	if code != 2 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Peer list saved to ", "Peers are not answering this node: 12 discovery pings since the start,",
		"The validator is NOT participating.", "The peer list from before the swap: ",
		`docs/recovery.md, "Peers do not answer after the cutover"`, "Afterwards: monad-failover --resume",
		"CUTOVER COMPLETE — VERIFICATION PENDING", "Key backups exported")
	reject(t, out, "VALIDATOR PROMOTION COMPLETE", "Node reports syncing after")
	saved, _ := filepath.Glob(filepath.Join(h.p.BackupRoot, "failover-*", "peers.toml"))
	if len(saved) != 1 || h.read(saved[0]) != "[[peers]]\n" {
		t.Fatalf("peer list not saved: %v", saved)
	}
	// the copy is private whatever mode the node's own file had
	if fi, err := os.Stat(saved[0]); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("saved peer list mode: %v %v", fi, err)
	}

	// One answered ping is a node that is joining: the ordinary wait applies.
	f, _ := os.OpenFile(journal, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(`{"fields":{"message":"promoting peer to routing info"}}` + "\n")
	f.Close()
	code, out = h.run("", Options{Resume: true})
	if code != 2 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Node reports syncing after 0s — not in-sync yet.")
	reject(t, out, "Peers are not answering")
}

func TestMissingPeerListDoesNotStopTheCutover(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	code, out := h.normalRun()
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "VALIDATOR PROMOTION COMPLETE")
	reject(t, out, "Peer list saved", "Could not save the peer list")
}

// A power loss during the swap can bring a staged file back empty. The
// refusal must not claim the live node is untouched: one key is already in.
func TestEmptyStagedFileAfterTheCutoverBeganIsNotCalledUnchanged(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	fired := false
	old := place.Rename
	place.Rename = func(a, b string) error {
		if b == h.p.BlsKey && !fired {
			fired = true
			return errors.New("simulated rename failure")
		}
		return os.Rename(a, b)
	}
	defer func() { place.Rename = old }()
	if code, out := h.run(normalStdin(beneficiary, nodeName, "8"), h.normalOpts()); code != 1 || h.stateValue("cutover_started") != "1" {
		t.Fatalf("setup:\n%s", out)
	}
	if err := os.Truncate(h.d.BlsNew, 0); err != nil {
		t.Fatal(err)
	}
	starts := strings.Count(h.mockLog(), "systemctl start")
	code, out := h.run(resumeStdin, Options{Resume: true, PublicIP: publicIP})
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "the BLS key is neither intact in staging nor in place with the confirmed content.",
		"This cutover had already begun", "Do NOT start them.", "Restore this node's previous identity from: ")
	reject(t, out, "Nothing has been changed on the live node", "VALIDATOR PROMOTION COMPLETE")
	if strings.Count(h.mockLog(), "systemctl start") != starts {
		t.Error("services were started")
	}
}
