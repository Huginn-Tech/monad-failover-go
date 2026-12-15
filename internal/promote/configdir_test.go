package promote

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/s0urledd/monad-failover-go/internal/place"
	"github.com/s0urledd/monad-failover-go/internal/testutil"
)

// The config directory belongs to the monad account. While the services are
// down that account can move the directory aside and leave a symlink at its
// path. These tests play that account.

// systemctlBefore puts a systemctl in front of the mock that runs the given
// bash line first and then hands over to the mock.
func (h *harness) systemctlBefore(line string) {
	h.t.Helper()
	dir := filepath.Join(h.root, "systemctl-before")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		h.t.Fatal(err)
	}
	script := "#!/usr/bin/env bash\n" + line + "\nexec '" + filepath.Join(repoRoot(h.t), "tests", "mocks", "systemctl") + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
		h.t.Fatal(err)
	}
	h.t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

// servicesLeftDown fails the test if the run unmasked or started anything.
func (h *harness) servicesLeftDown() {
	h.t.Helper()
	if l := h.mockLog(); strings.Contains(l, "systemctl start") || strings.Contains(l, "systemctl unmask") {
		h.t.Errorf("services were brought up:\n%s", l)
	}
	if out, _ := exec.Command("systemctl", "is-enabled", "monad-bft").Output(); strings.TrimSpace(string(out)) != "masked" {
		h.t.Errorf("monad-bft not masked: %q", out)
	}
}

// putBack removes the symlink and returns the directory to its path.
func (h *harness) putBack(moved string) {
	h.t.Helper()
	if err := os.Remove(h.p.ConfigDir); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Rename(moved, h.p.ConfigDir); err != nil {
		h.t.Fatal(err)
	}
}

// A config path that already has a symlink in it is refused at the start of
// the run, not with the services stopped.
func TestSymlinkedConfigPathIsRefusedBeforeAnythingChanges(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	moved := h.p.ConfigDir + ".real"
	if err := os.Rename(h.p.ConfigDir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, h.p.ConfigDir); err != nil {
		t.Fatal(err)
	}
	code, out := h.normalRun()
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	// the refusal names the part of the path that is the link, and what to do
	// about a link MONAD_HOME cannot route around
	refusal := "Cannot use the config directory " + h.p.ConfigDir + ": " + h.p.ConfigDir + " is a symbolic link."
	expect(t, out, refusal, "If the link is "+h.p.MonadHome+" or above it, set MONAD_HOME",
		"If it is below, replace the link with the", "Nothing has been changed. Fix the path, then run monad-failover again.")
	reject(t, out, "Config backed up to")
	h.assertServicesUntouched()

	// the dry run makes the same check and gives the same explanation
	code, out = h.dryRun(h.keys)
	if code != 1 {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	expect(t, out, refusal, "If it is below, replace the link with the", "Preflight failed")

	// a link above the config directory is named as that part of the path
	h.putBack(moved)
	bft := filepath.Dir(h.p.ConfigDir)
	if err := os.Rename(bft, bft+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bft+".real", bft); err != nil {
		t.Fatal(err)
	}
	code, out = h.dryRun(h.keys)
	if code != 1 {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	expect(t, out, "Cannot use the config directory "+h.p.ConfigDir+": "+bft+" is a symbolic link.")
}

// A resume into a begun cutover that cannot open the config directory says
// so. It does not send the operator to a rollback: the files already placed
// are intact behind the path.
func TestResumeIntoBegunCutoverNamesAnUnopenableConfigPath(t *testing.T) {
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
	if code, out := h.normalRun(); code != 1 || h.stateValue("cutover_started") != "1" {
		t.Fatalf("setup: exit %d:\n%s", code, out)
	}
	moved := h.p.ConfigDir + ".moved"
	if err := os.Rename(h.p.ConfigDir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, h.p.ConfigDir); err != nil {
		t.Fatal(err)
	}

	code, out := h.run(resumeStdin, Options{Resume: true, PublicIP: publicIP})
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Cannot open the config directory "+h.p.ConfigDir+" safely: "+h.p.ConfigDir+" is a symbolic link.",
		"Check that the services are stopped and masked, and keep them so", "then continue with: monad-failover --resume")
	reject(t, out, "is neither intact in staging nor in place", "Restore this node's previous identity from", "VALIDATOR PROMOTION COMPLETE")
	h.servicesLeftDown()

	h.putBack(moved)
	code, out = h.run(resumeStdin, Options{Resume: true, PublicIP: publicIP})
	if code != 0 {
		t.Fatalf("resume exit %d:\n%s", code, out)
	}
	expect(t, out, "SECP key already in place from a previous cutover attempt", "BLS key placed", "node.toml placed", "VALIDATOR PROMOTION COMPLETE")
}

// Swapped while the services were being stopped: the run must not follow the
// symlink, must write nothing where it points, and must finish once the
// directory is back.
func TestConfigDirSwappedDuringTheStopIsNotFollowed(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	moved := h.p.ConfigDir + ".moved"
	elsewhere := filepath.Join(h.root, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	once := filepath.Join(h.root, "swap-on-stop")
	if err := os.WriteFile(once, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	h.systemctlBefore("if [[ \"${1:-}\" == stop && -e '" + once + "' ]]; then rm -f '" + once + "'; mv '" + h.p.ConfigDir + "' '" + moved + "'; ln -s '" + elsewhere + "' '" + h.p.ConfigDir + "'; fi")

	code, out := h.normalRun()
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Services stopped", "Cannot open the config directory "+h.p.ConfigDir,
		"The services are stopped and masked; this attempt has placed no file.",
		"docs/recovery.md, then continue with: monad-failover --resume")
	reject(t, out, "SECP key placed", "VALIDATOR PROMOTION COMPLETE")
	h.servicesLeftDown()
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("files were created where the symlink points: %v", entries)
	}
	if !strings.Contains(h.read(filepath.Join(moved, "id-secp")), "ikm="+strings.Repeat("9", 64)) {
		t.Error("the node's own key was replaced")
	}

	h.putBack(moved)
	code, out = h.run(resumeStdin, Options{Resume: true, PublicIP: publicIP})
	if code != 0 {
		t.Fatalf("resume exit %d:\n%s", code, out)
	}
	expect(t, out, "SECP key placed", "BLS key placed", "node.toml placed", "VALIDATOR PROMOTION COMPLETE")
	// an enable that works is not mentioned
	reject(t, out, "Could not enable")
}

// Swapped in the middle of the placements: every file still lands in the
// directory that was opened, nothing is created where the symlink points,
// and the run stops before the start because the node would read elsewhere.
func TestConfigDirSwappedDuringThePlacementStopsBeforeStart(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	moved := h.p.ConfigDir + ".moved"
	elsewhere := filepath.Join(h.root, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	swapped := false
	old := place.Rename
	place.Rename = func(a, b string) error {
		if !swapped {
			swapped = true
			if err := os.Rename(h.p.ConfigDir, moved); err != nil {
				return err
			}
			if err := os.Symlink(elsewhere, h.p.ConfigDir); err != nil {
				return err
			}
		}
		// What the rename on the descriptor does: it stays in the directory
		// that was opened, wherever that directory is now.
		return os.Rename(filepath.Join(moved, filepath.Base(a)), filepath.Join(moved, filepath.Base(b)))
	}
	defer func() { place.Rename = old }()

	code, out := h.normalRun()
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "SECP key placed", "BLS key placed", "node.toml placed", "Live identity matches what was placed",
		"The config directory "+h.p.ConfigDir+" was replaced while the services were stopped.",
		"The services stay stopped and masked. Do NOT start them.",
		"docs/recovery.md, then continue with: monad-failover --resume")
	reject(t, out, "Services started", "VALIDATOR PROMOTION COMPLETE")
	h.servicesLeftDown()
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("files were created where the symlink points: %v", entries)
	}
	if !strings.Contains(h.read(filepath.Join(moved, "id-secp")), "ikm="+testutil.SecpIKM) ||
		!strings.Contains(h.read(filepath.Join(moved, "id-bls")), "ikm="+testutil.BlsIKM) {
		t.Error("the validator keys are not in the directory that was opened")
	}
	if entries, _ := os.ReadDir(moved); len(entries) != 3 {
		t.Errorf("temporary files left in the config directory: %v", entries)
	}
	if h.stateValue("swap_done") != "1" || h.stateValue("last_step") != "6" {
		t.Errorf("state swap_done=%q last_step=%q", h.stateValue("swap_done"), h.stateValue("last_step"))
	}

	place.Rename = old
	h.putBack(moved)
	code, out = h.run(resumeStdin, Options{Resume: true, PublicIP: publicIP})
	if code != 0 {
		t.Fatalf("resume exit %d:\n%s", code, out)
	}
	expect(t, out, "Files were already swapped by an earlier attempt; bringing services up",
		"Live identity matches what was placed", "VALIDATOR PROMOTION COMPLETE")
}

// A failed enable does not stop the start, but the operator is told that
// the units may not come back after a reboot.
func TestFailedEnableIsWarnedNotFatal(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	h.systemctlBefore("[[ \"${1:-}\" == enable ]] && exit 1")
	code, out := h.normalRun()
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Services started", "Could not enable monad-bft monad-execution: started now, but they may not start at boot.",
		"Run: systemctl enable monad-bft monad-execution", "VALIDATOR PROMOTION COMPLETE")
}
