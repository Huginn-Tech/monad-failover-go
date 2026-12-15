package promote

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/s0urledd/monad-failover-go/internal/place"
	"github.com/s0urledd/monad-failover-go/internal/testutil"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// ── 0.4.5: where the secrets go ──

// A shell and systemd take the last of two KEYSTORE_PASSWORD lines, this
// tool would take the first. The file is refused with the reason, by the
// dry run and before a live run writes anything.
func TestDuplicatePasswordLineIsRefusedWithTheReason(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	os.WriteFile(h.p.EnvFile, []byte("KEYSTORE_PASSWORD='old'\nKEYSTORE_PASSWORD='testpass'\n"), 0o600)
	want := "KEYSTORE_PASSWORD in " + h.p.EnvFile + " cannot be used: the file has more than one KEYSTORE_PASSWORD line."
	code, out := h.dryRun(h.keys)
	if code != 1 {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	expect(t, out, want, "this tool must read the same value", "Preflight failed")
	reject(t, out, "KEYSTORE_PASSWORD set", "KEYSTORE_PASSWORD not set")
	code, out = h.normalRun()
	if code != 1 {
		t.Fatalf("live exit %d:\n%s", code, out)
	}
	expect(t, out, want, "Nothing has been changed.")
	reject(t, out, "[1/8] PREFLIGHT")
	h.assertServicesUntouched()
	if h.stateExists() {
		t.Error("state written by the refused run")
	}
}

// The password as this tool reads it must open the keys the node runs with
// today. A value that does not is found by the dry run and stops a live run
// before anything is backed up or staged.
func TestPasswordThatDoesNotOpenTheLiveKeysStopsBeforeStaging(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	if code, out := h.dryRun(h.keys); code != 0 || !strings.Contains(out, "KEYSTORE_PASSWORD opens this node's id-secp and id-bls") {
		t.Fatalf("healthy dry run: exit %d:\n%s", code, out)
	}
	before := h.liveSHAs()
	// what a shell reads as testpass, and this tool as the whole line
	os.WriteFile(h.p.EnvFile, []byte("KEYSTORE_PASSWORD=testpass # node keys\n"), 0o600)
	want := "KEYSTORE_PASSWORD as this tool reads it from " + h.p.EnvFile + " does not open this node's own id-secp."
	code, out := h.dryRun(h.keys)
	if code != 1 {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	expect(t, out, "KEYSTORE_PASSWORD set", want, "duplicate KEYSTORE_PASSWORD lines, quotes or trailing spaces", "Preflight failed")
	code, out = h.normalRun()
	if code != 1 {
		t.Fatalf("live exit %d:\n%s", code, out)
	}
	expect(t, out, want, "this tool must read the same value", "Nothing on this node has been changed.")
	reject(t, out, "[1/8] PREFLIGHT", "BACKUP CURRENT CONFIG", "VALIDATOR KEY IMPORT")
	h.assertServicesUntouched()
	if h.liveSHAs() != before {
		t.Error("live files changed")
	}
	if h.stateExists() {
		t.Error("state written by the refused run")
	}
	for _, f := range []string{h.d.SecpNew, h.d.BlsNew, h.d.TomlNew} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("staged by the refused run: %s", f)
		}
	}
	if dirs, _ := filepath.Glob(filepath.Join(h.p.BackupRoot, "failover-*")); len(dirs) != 0 {
		t.Errorf("identity backup made by the refused run: %v", dirs)
	}

	// each keystore is opened: one that differs is named
	h2 := newHarness(t)
	h2.healthyEnv()
	h2.mock("monad-keystore", "import", "--ikm", strings.Repeat("8", 64), "--keystore-path", h2.p.BlsKey, "--password", "another")
	code, out = h2.dryRun(h2.keys)
	if code != 1 {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	expect(t, out, "does not open this node's own id-bls.")
	if code, out := h2.normalRun(); code != 1 || !strings.Contains(out, "does not open this node's own id-bls.") {
		t.Fatalf("live exit %d:\n%s", code, out)
	}
	h2.assertServicesUntouched()
}

// The operator's backup files are plaintext secrets. A file or directory
// other accounts can read is warned about, in the dry run and at the
// import; it never stops either.
func TestKeyBackupsOtherAccountsCanReadAreWarnedAbout(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	warning := "The key backups in " + h.keys + " can be read by other accounts on this server:"
	if code, out := h.dryRun(h.keys); code != 0 || strings.Contains(out, warning) {
		t.Fatalf("private backups: exit %d:\n%s", code, out)
	}
	secp := filepath.Join(h.keys, "secp-backup")
	bls := filepath.Join(h.keys, "bls-backup")
	if err := os.Chmod(secp, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := h.dryRun(h.keys)
	if code != 0 {
		t.Fatalf("a warning must not fail the dry run: exit %d:\n%s", code, out)
	}
	expect(t, out, warning, secp+" is open to group or others (mode 644)", "the validator's secret keys, unencrypted",
		"chown root:root "+h.keys+" "+secp+" "+bls, "chmod 700 "+h.keys, "chmod 600 "+secp+" "+bls, "Preflight passed")
	reject(t, out, bls+" is open", h.keys+" is open")
	code, out = h.normalRun()
	if code != 0 {
		t.Fatalf("a warning must not stop the run: exit %d:\n%s", code, out)
	}
	expect(t, out, warning, secp+" is open to group or others (mode 644)", "IKM secrets extracted from backup files", "VALIDATOR PROMOTION COMPLETE")

	// the directory counts as well
	h2 := newHarness(t)
	h2.healthyEnv()
	if err := os.Chmod(h2.keys, 0o755); err != nil {
		t.Fatal(err)
	}
	code, out = h2.dryRun(h2.keys)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, h2.keys+" is open to group or others (mode 755)", "Preflight passed")
}

// An export is read back before it takes its final name. One that lists
// another key is discarded with the temporary file, the state is kept, and
// the resume exports again. Temporary files a killed run left are removed.
func TestExportOfAnotherKeyIsDiscardedAndResumeExportsAgain(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	os.MkdirAll(h.p.BackupRoot, 0o700)
	stale := filepath.Join(h.p.BackupRoot, ".key-backup-stale")
	os.WriteFile(stale, []byte("Keystore secret: "+testutil.SecpIKM+"\n"), 0o600)
	blsBackup := filepath.Join(h.p.BackupRoot, "bls-backup")
	os.WriteFile(blsBackup, []byte("earlier export\n"), 0o600)
	t.Setenv("MOCK_WRONG_PUB_PATH", h.p.BlsKey)
	code, out := h.normalRun()
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "Could not re-export key backups.", "The export did not produce a backup of the migrated key.",
		"The validator services are running on this host", "do not rely on", "monad-failover --resume")
	reject(t, out, "VALIDATOR PROMOTION COMPLETE", "Key backups exported", "Key backup export failed after cutover.")
	if h.stateValue("last_step") != "7" || h.stateValue("backups_exported") == "1" {
		t.Errorf("state: last_step=%q backups_exported=%q", h.stateValue("last_step"), h.stateValue("backups_exported"))
	}
	if _, err := os.Stat(blsBackup); !os.IsNotExist(err) {
		t.Error("an export of another key was kept as bls-backup")
	}
	if left, _ := filepath.Glob(filepath.Join(h.p.BackupRoot, ".key-backup-*")); len(left) != 0 {
		t.Errorf("temporary exports left behind: %v", left)
	}
	if baks, _ := filepath.Glob(filepath.Join(h.p.BackupRoot, "bls-backup.*.bak")); len(baks) != 1 {
		t.Errorf("previous bls-backup not preserved: %v", baks)
	}
	if strings.Contains(h.runLog(), testutil.BlsIKM) {
		t.Error("a secret reached the run log")
	}

	os.Unsetenv("MOCK_WRONG_PUB_PATH")
	stops := strings.Count(h.mockLog(), "systemctl stop")
	code, out = h.run("", Options{Resume: true, PublicIP: publicIP})
	if code != 0 {
		t.Fatalf("resume exit %d:\n%s", code, out)
	}
	expect(t, out, "Key backups exported", "VALIDATOR PROMOTION COMPLETE")
	if got := h.read(blsBackup); !strings.Contains(got, "BLS public key: "+testutil.MockBls) || !strings.Contains(got, "Keystore secret: "+testutil.BlsIKM) {
		t.Errorf("bls-backup after the resume:\n%s", got)
	}
	if strings.Count(h.mockLog(), "systemctl stop") != stops {
		t.Error("resume repeated the cutover")
	}
}

// Outside the test suite, hidden entry without a terminal is refused before
// the prompt: nothing there would hide what is typed.
func TestManualIKMEntryIsRefusedWithoutATerminal(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	h.p.Sandbox = false
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	wr.WriteString(testutil.SecpIKM + "\n" + testutil.BlsIKM + "\n")
	wr.Close()
	defer rd.Close()
	var buf bytes.Buffer
	r := New(ui.New(&buf, &buf, rd), h.p, h.d, Options{KeySourceDir: "-", Argv0: "monad-failover"})
	err = r.importKeys()
	var f *ui.Fatal
	if !errors.As(err, &f) || !strings.Contains(f.Msg, "Manual IKM entry needs an interactive terminal") {
		t.Fatalf("got %v", err)
	}
	if lines := strings.Join(f.Lines, "\n"); !strings.Contains(lines, "monad-failover --resume --backup-dir <dir>") {
		t.Errorf("no next command:\n%s", lines)
	}
	reject(t, buf.String(), "Input is hidden", "IKM_HEX")
	if _, err := os.Stat(h.d.SecpNew); err == nil {
		t.Error("a key was imported")
	}
}

// Once the cutover has begun, a refused .env does not claim that nothing was
// changed, and it names the resume.
func TestRefusedPasswordLineAfterTheCutoverBeganNamesTheResume(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	old := place.Rename
	place.Rename = func(a, b string) error {
		if b == h.p.BlsKey {
			return errors.New("simulated rename failure")
		}
		return os.Rename(a, b)
	}
	defer func() { place.Rename = old }()
	if code, out := h.normalRun(); code != 1 || h.stateValue("cutover_started") != "1" {
		t.Fatalf("setup: exit %d:\n%s", code, out)
	}
	os.WriteFile(h.p.EnvFile, []byte("KEYSTORE_PASSWORD='testpass'\nKEYSTORE_PASSWORD='testpass'\n"), 0o600)
	code, out := h.run(resumeStdin, Options{Resume: true, PublicIP: publicIP})
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	expect(t, out, "cannot be used: the file has more than one KEYSTORE_PASSWORD line.",
		"The cutover had already begun; nothing more was changed.", "then run: monad-failover --resume")
	reject(t, out, "Nothing has been changed.", "Cutover confirmed")
	if strings.Contains(h.mockLog(), "systemctl start") {
		t.Error("services were started")
	}
}

// A .env that is not a plain file is refused with what it is, by the dry
// run and by the live run: this tool reads it as root and follows no link.
func TestEnvFileThatIsASymlinkIsRefusedWithTheReason(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	moved := h.p.EnvFile + ".real"
	if err := os.Rename(h.p.EnvFile, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, h.p.EnvFile); err != nil {
		t.Fatal(err)
	}
	want := "Cannot read " + h.p.EnvFile + ": " + h.p.EnvFile + " is a symbolic link."
	code, out := h.dryRun(h.keys)
	if code != 1 {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	expect(t, out, want, "Preflight failed")
	reject(t, out, "KEYSTORE_PASSWORD set", "KEYSTORE_PASSWORD not set")
	code, out = h.normalRun()
	if code != 1 {
		t.Fatalf("live exit %d:\n%s", code, out)
	}
	expect(t, out, want, "Nothing has been changed.")
	h.assertServicesUntouched()
	if h.stateExists() {
		t.Error("state written by the refused run")
	}
}

// A key tool is judged by who could replace it, or put another in front of
// it: the directory it is found in, the file behind a symlink, that file's
// directory, the directories above them, and the PATH entries that come
// first.
func TestKeyToolAnotherAccountCouldReplaceIsFound(t *testing.T) {
	// One private directory stands in for the filesystem root: what lies
	// above a temporary directory is not this test's to judge. The faults
	// name resolved paths, and t.TempDir honours the umask.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err == nil {
		err = os.Chmod(base, 0o700)
	}
	if err != nil {
		t.Fatal(err)
	}
	private := func(parts ...string) string {
		d := filepath.Join(append([]string{base}, parts...)...)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		return d
	}
	script := func(path string) {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	uid := os.Geteuid()
	fault := func(name string) string { return toolFaultBelow(name, uid, base) }
	open := func(dir string) string { return dir + " is open to group or others (mode 777)" }

	bin, store := private("bin"), private("store")
	tool := filepath.Join(bin, "mf-key-tool")
	script(tool)
	t.Setenv("PATH", bin)
	if got := fault("mf-key-tool"); got != "" {
		t.Fatalf("a private tool was refused: %s", got)
	}
	if got := fault("mf-no-such-tool"); got != "" {
		t.Errorf("a missing tool is the command check's finding: %s", got)
	}
	if got := toolFaultBelow("mf-key-tool", uid+1, base); !strings.Contains(got, "is owned by uid") {
		t.Errorf("foreign owner: %q", got)
	}
	os.Chmod(tool, 0o775)
	if got := fault("mf-key-tool"); !strings.Contains(got, tool+" is open to group or others (mode 775)") {
		t.Errorf("writable tool: %q", got)
	}
	os.Chmod(tool, 0o755)
	os.Chmod(bin, 0o777)
	if got := fault("mf-key-tool"); !strings.Contains(got, open(bin)) {
		t.Errorf("writable directory: %q", got)
	}
	os.Chmod(bin, 0o700)

	// behind a symlink, the file it points at and that file's directory
	target := filepath.Join(store, "mf-linked-tool")
	script(target)
	if err := os.Symlink(target, filepath.Join(bin, "mf-linked-tool")); err != nil {
		t.Fatal(err)
	}
	if got := fault("mf-linked-tool"); got != "" {
		t.Fatalf("a private linked tool was refused: %s", got)
	}
	os.Chmod(store, 0o777)
	if got := fault("mf-linked-tool"); !strings.Contains(got, open(store)) {
		t.Errorf("writable directory behind the symlink: %q", got)
	}
	os.Chmod(store, 0o700)

	// a directory above the tool's own
	opt := private("opt")
	deep := private("opt", "tools")
	script(filepath.Join(deep, "mf-deep-tool"))
	t.Setenv("PATH", deep)
	if got := fault("mf-deep-tool"); got != "" {
		t.Fatalf("a tool below private directories was refused: %s", got)
	}
	os.Chmod(opt, 0o777)
	if got := fault("mf-deep-tool"); !strings.Contains(got, open(opt)) {
		t.Errorf("writable directory above the tool: %q", got)
	}
	// the sticky bit does not make it a place for a key tool
	os.Chmod(opt, 0o777|os.ModeSticky)
	if got := fault("mf-deep-tool"); !strings.Contains(got, open(opt)) {
		t.Errorf("sticky writable directory above the tool: %q", got)
	}
	os.Chmod(opt, 0o700)

	// a PATH entry in front of the tool's
	early := private("early")
	absent := filepath.Join(early, "not-there-yet")
	for _, path := range []string{early + ":" + bin, absent + ":" + bin} {
		t.Setenv("PATH", path)
		if got := fault("mf-key-tool"); got != "" {
			t.Fatalf("PATH %s: a private earlier entry was refused: %s", path, got)
		}
	}
	os.Chmod(early, 0o777)
	for entry, path := range map[string]string{early: early + ":" + bin, absent: absent + ":" + bin} {
		t.Setenv("PATH", path)
		if got := fault("mf-key-tool"); !strings.Contains(got, "PATH lists "+entry+" in front of it, and "+open(early)) {
			t.Errorf("PATH %s: %q", path, got)
		}
	}
	// behind the tool's own entry it cannot come first
	t.Setenv("PATH", bin+":"+early)
	if got := fault("mf-key-tool"); got != "" {
		t.Errorf("an entry behind the tool's was judged: %s", got)
	}
	os.Chmod(early, 0o700)
	// the current directory, written as an empty entry or by name
	for _, path := range []string{":" + bin, ".:" + bin, "relative/bin:" + bin} {
		t.Setenv("PATH", path)
		if got := fault("mf-key-tool"); !strings.Contains(got, "PATH has the empty or relative entry") {
			t.Errorf("PATH %s: %q", path, got)
		}
	}
}
