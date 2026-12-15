package place

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// tempDir is t.TempDir with symlinks resolved: OpenDir follows none, and a
// TMPDIR that sits behind one must not fail the tests.
func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func setup(t *testing.T, content string) (staged, live, want string) {
	t.Helper()
	dir := tempDir(t)
	staged = filepath.Join(dir, "staging", "id-secp.new")
	live = filepath.Join(dir, "config", "id-secp")
	os.MkdirAll(filepath.Dir(staged), 0o700)
	os.MkdirAll(filepath.Dir(live), 0o755)
	os.WriteFile(staged, []byte(content), 0o600)
	os.WriteFile(live, []byte("old identity"), 0o600)
	return staged, live, FileSHA(staged)
}

// openDir opens the directory holding the live file.
func openDir(t *testing.T, live string) *Dir {
	t.Helper()
	d, err := OpenDir(filepath.Dir(live))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func fatalMsg(t *testing.T, err error, want string) {
	t.Helper()
	var f *ui.Fatal
	if !errors.As(err, &f) || !strings.Contains(f.Msg+"\n"+strings.Join(f.Lines, "\n"), want) {
		t.Fatalf("expected Fatal containing %q, got %v", want, err)
	}
}

func TestFileSHA(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, []byte("abc"), 0o600)
	if got := FileSHA(p); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("sha = %s", got)
	}
	if got := FileSHA("/nonexistent"); got != "" {
		t.Errorf("missing file sha = %q", got)
	}
	link := p + ".link"
	os.Symlink(p, link)
	if got := FileSHA(link); got != "" {
		t.Errorf("symlink followed: sha = %q", got)
	}
}

func TestVerifiedPlacesAndCleansUp(t *testing.T) {
	staged, live, want := setup(t, "new identity")
	d := openDir(t, live)
	already, err := Verified(staged, d, "id-secp", want, "SECP key", "/b")
	if err != nil || already {
		t.Fatalf("place: already=%v err=%v", already, err)
	}
	got, _ := os.ReadFile(live)
	if string(got) != "new identity" {
		t.Errorf("live = %q", got)
	}
	if _, err := os.Stat(staged); err == nil {
		t.Error("staged file left behind")
	}
	fi, _ := os.Stat(live)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("live mode %v", fi.Mode())
	}
	entries, _ := os.ReadDir(filepath.Dir(live))
	if len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}
	// second attempt: already in place
	already, err = Verified(staged, d, "id-secp", want, "SECP key", "/b")
	if err != nil || !already {
		t.Errorf("resume: already=%v err=%v", already, err)
	}
}

func TestVerifiedRenameFailureLeavesNothingChanged(t *testing.T) {
	staged, live, want := setup(t, "new identity")
	d := openDir(t, live)
	old := Rename
	Rename = func(a, b string) error { return errors.New("simulated") }
	defer func() { Rename = old }()
	_, err := Verified(staged, d, "id-secp", want, "SECP key", "/b")
	if !errors.Is(err, ErrNotPlaced) {
		t.Fatalf("got %v", err)
	}
	got, _ := os.ReadFile(live)
	if string(got) != "old identity" {
		t.Error("live file changed")
	}
	if _, err := os.Stat(staged); err != nil {
		t.Error("staged file removed although nothing was placed")
	}
	entries, _ := os.ReadDir(filepath.Dir(live))
	if len(entries) != 1 {
		t.Errorf("temporary file left behind: %v", entries)
	}
}

func TestVerifiedRefusesWhenNeitherStagedNorPlaced(t *testing.T) {
	staged, live, want := setup(t, "new identity")
	d := openDir(t, live)
	os.Remove(staged)
	_, err := Verified(staged, d, "id-secp", want, "SECP key", "/b")
	fatalMsg(t, err, "neither staged nor already in place")
	os.Remove(live)
	os.Symlink("/etc/hostname", live)
	_, err = Verified(staged, d, "id-secp", want, "SECP key", "/b")
	fatalMsg(t, err, "is a symlink — refusing to continue.")
}

// The account that owns the config directory can move it aside and leave a
// symlink at its path. The placement must stay in the directory that was
// opened, create nothing where the link points, and the change must be seen
// before anything is started.
func TestPlacementStaysInTheOpenedDirectory(t *testing.T) {
	staged, live, want := setup(t, "new identity")
	config := filepath.Dir(live)
	d := openDir(t, live)
	if !d.StillAt() {
		t.Fatal("a directory that was not touched is reported as replaced")
	}
	moved := config + ".moved"
	elsewhere := filepath.Join(filepath.Dir(config), "elsewhere")
	if err := os.Mkdir(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(config, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, config); err != nil {
		t.Fatal(err)
	}

	already, err := Verified(staged, d, "id-secp", want, "SECP key", "/b")
	if err != nil || already {
		t.Fatalf("place: already=%v err=%v", already, err)
	}
	if got, _ := os.ReadFile(filepath.Join(moved, "id-secp")); string(got) != "new identity" {
		t.Errorf("file in the opened directory = %q", got)
	}
	if entries, _ := os.ReadDir(moved); len(entries) != 1 {
		t.Errorf("temporary files left in the opened directory: %v", entries)
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("files were created where the symlink points: %v", entries)
	}
	if err := CheckLive(d, "id-secp", want, "the SECP key", "/b"); err != nil {
		t.Errorf("verification through the descriptor: %v", err)
	}
	if d.StillAt() {
		t.Error("the replaced directory was not noticed")
	}

	// Put back, the path leads to the opened directory again.
	os.Remove(config)
	if err := os.Rename(moved, config); err != nil {
		t.Fatal(err)
	}
	if !d.StillAt() {
		t.Error("the restored directory is still reported as replaced")
	}
}

func TestOpenDirRefusesSymlinkedComponents(t *testing.T) {
	root := tempDir(t)
	config := filepath.Join(root, "home", "config")
	if err := os.MkdirAll(config, 0o755); err != nil {
		t.Fatal(err)
	}
	// the last component
	last := filepath.Join(root, "home", "link")
	os.Symlink(config, last)
	if d, err := OpenDir(last); err == nil {
		d.Close()
		t.Error("a symlink as the last component was followed")
	}
	// a component on the way
	mid := filepath.Join(root, "mid")
	os.Symlink(filepath.Join(root, "home"), mid)
	if d, err := OpenDir(filepath.Join(mid, "config")); err == nil {
		d.Close()
		t.Error("a symlink on the way was followed")
	}
	// not a directory, and not there
	file := filepath.Join(root, "file")
	os.WriteFile(file, nil, 0o600)
	if d, err := OpenDir(file); err == nil {
		d.Close()
		t.Error("a regular file was opened as a directory")
	}
	if d, err := OpenDir(filepath.Join(root, "absent")); err == nil {
		d.Close()
		t.Error("a missing directory was opened")
	}
	// the real path
	d, err := OpenDir(config)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if !d.StillAt() {
		t.Error("the opened directory is reported as replaced")
	}
}

func TestDirRefusesSymlinkAndSpecialEntries(t *testing.T) {
	_, live, _ := setup(t, "x")
	config := filepath.Dir(live)
	d := openDir(t, live)
	uid, gid := os.Geteuid(), os.Getegid()

	if got := d.SHA("id-secp"); got == "" || got != FileSHA(live) {
		t.Errorf("sha of a regular entry = %q", got)
	}
	if err := d.CheckMetadata("id-secp", uid, gid); err != nil {
		t.Errorf("metadata of a regular 0600 entry: %v", err)
	}
	if err := os.Chmod(live, 0o644); err != nil {
		t.Fatal(err)
	}
	if d.CheckMetadata("id-secp", uid, gid) == nil {
		t.Error("mode 0644 accepted")
	}
	if d.CheckMetadata("id-secp", uid+1, gid) == nil {
		t.Error("foreign owner accepted")
	}

	// a symlink to a file with exactly the expected content and mode
	target := filepath.Join(filepath.Dir(config), "target")
	os.WriteFile(target, []byte("old identity"), 0o600)
	os.Symlink(target, filepath.Join(config, "link"))
	if got := d.SHA("link"); got != "" {
		t.Errorf("symlink entry hashed: %q", got)
	}
	if d.CheckMetadata("link", uid, gid) == nil {
		t.Error("symlink entry passed the metadata check")
	}
	// a FIFO must be refused, not waited on
	if err := syscall.Mkfifo(filepath.Join(config, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := d.SHA("fifo"); got != "" {
		t.Errorf("fifo entry hashed: %q", got)
	}
	if d.CheckMetadata("fifo", uid, gid) == nil {
		t.Error("fifo entry passed the metadata check")
	}
	// a name is one entry of the directory, never a path out of it
	if got := d.SHA("../target"); got != "" {
		t.Errorf("path outside the directory hashed: %q", got)
	}
	if got := d.SHA("absent"); got != "" {
		t.Errorf("missing entry hashed: %q", got)
	}
	if d.CheckMetadata("absent", uid, gid) == nil {
		t.Error("missing entry passed the metadata check")
	}
}

func TestVerifyStagedOrPlaced(t *testing.T) {
	staged, live, want := setup(t, "new identity")
	if err := VerifyStagedOrPlaced(staged, live, want, "the SECP key"); err != nil {
		t.Fatal(err)
	}
	// changed after confirmation
	os.WriteFile(staged, []byte("tampered"), 0o600)
	fatalMsg(t, VerifyStagedOrPlaced(staged, live, want, "the SECP key"), "changed after it was prepared and confirmed.")
	// missing recorded checksum
	fatalMsg(t, VerifyStagedOrPlaced(staged, live, "", "the SECP key"), "No recorded checksum for the SECP key")
	fatalMsg(t, VerifyStagedOrPlaced(staged, live, "ABC", "the SECP key"), "No recorded checksum for the SECP key")
	// symlink in staging
	os.Remove(staged)
	os.Symlink(live, staged)
	fatalMsg(t, VerifyStagedOrPlaced(staged, live, want, "the SECP key"), "is a symlink — refusing to place it.")
	// gone from staging, live has the confirmed content: fine
	os.Remove(staged)
	os.WriteFile(live, []byte("new identity"), 0o600)
	if err := VerifyStagedOrPlaced(staged, live, want, "the SECP key"); err != nil {
		t.Errorf("already placed: %v", err)
	}
	// gone from staging, live differs: refuse before stopping anything
	os.WriteFile(live, []byte("other"), 0o600)
	fatalMsg(t, VerifyStagedOrPlaced(staged, live, want, "the SECP key"), "Staging files are missing — refusing to stop services.")
	// gone from staging, live is a symlink to the confirmed content: refuse
	target := filepath.Join(filepath.Dir(staged), "target")
	os.WriteFile(target, []byte("new identity"), 0o600)
	os.Remove(live)
	os.Symlink(target, live)
	fatalMsg(t, VerifyStagedOrPlaced(staged, live, want, "the SECP key"), "is a symlink — refusing to continue.")
}

func TestCheckLive(t *testing.T) {
	_, live, _ := setup(t, "x")
	d := openDir(t, live)
	want := FileSHA(live)
	if err := CheckLive(d, "id-secp", want, "the SECP key", "/b"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(live, []byte("changed"), 0o600)
	fatalMsg(t, CheckLive(d, "id-secp", want, "the SECP key", "/b"), "no longer matches what the cutover placed.")
	fatalMsg(t, CheckLive(d, "id-secp", "", "the SECP key", "/b"), "No recorded checksum for the SECP key; refusing to start the services.")
	os.Remove(live)
	os.Symlink("/etc/hostname", live)
	fatalMsg(t, CheckLive(d, "id-secp", want, "the SECP key", "/b"), "is a symlink; refusing to start the services.")
}

func TestCopyPreserve(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	os.WriteFile(src, []byte("content"), 0o640)
	if err := os.Chmod(src, 0o640); err != nil { // Set the fixture mode independently of umask.
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "dst")
	if err := CopyPreserve(src, dst); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	fi, _ := os.Stat(dst)
	if string(got) != "content" || fi.Mode().Perm() != 0o640 {
		t.Errorf("copy: %q %v", got, fi.Mode())
	}
}

// The source of a copy can sit in a directory another account owns: a
// symlink is not followed, a FIFO is not waited on, and a file beyond the
// size limit is not copied.
func TestCopyPreserveRefusesWhatIsNotAPlainSmallFile(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out", "dst")
	if err := os.Mkdir(filepath.Dir(dst), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("content"), 0o600)
	link := filepath.Join(dir, "link")
	os.Symlink(target, link)
	if CopyPreserve(link, dst) == nil {
		t.Error("a symlink source was followed")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if CopyPreserve(fifo, dst) == nil {
		t.Error("a FIFO source was copied")
	}
	big := filepath.Join(dir, "big")
	os.WriteFile(big, nil, 0o600)
	if err := os.Truncate(big, maxCopy+1); err != nil {
		t.Fatal(err)
	}
	if CopyPreserve(big, dst) == nil {
		t.Error("a file over the size limit was copied")
	}
	if entries, _ := os.ReadDir(filepath.Dir(dst)); len(entries) != 0 {
		t.Errorf("a refused copy left files behind: %v", entries)
	}
	// exactly at the limit is still copied
	if err := os.Truncate(big, maxCopy); err != nil {
		t.Fatal(err)
	}
	if err := CopyPreserve(big, dst); err != nil {
		t.Errorf("a file at the size limit: %v", err)
	}
}

// The peer list is saved as a file of this process at 0600, whatever mode
// the source had, and a missing source is not an error.
func TestCopyPrivate(t *testing.T) {
	_, live, _ := setup(t, "x")
	config := filepath.Dir(live)
	out := filepath.Dir(config)
	d := openDir(t, live)
	peers := filepath.Join(config, "peers.toml")
	os.WriteFile(peers, []byte("[[peers]]\n"), 0o644)
	if err := os.Chmod(peers, 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(out, "peers.toml")
	copied, err := d.CopyPrivate("peers.toml", dst)
	if err != nil || !copied {
		t.Fatalf("copy: copied=%v err=%v", copied, err)
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "[[peers]]\n" || fi.Mode().Perm() != 0o600 {
		t.Errorf("copy: %q %v", got, fi.Mode())
	}
	copied, err = d.CopyPrivate("absent.toml", filepath.Join(out, "absent.toml"))
	if err != nil || copied {
		t.Errorf("missing source: copied=%v err=%v", copied, err)
	}
	os.Remove(peers)
	os.Symlink("/etc/hostname", peers)
	copied, err = d.CopyPrivate("peers.toml", filepath.Join(out, "linked.toml"))
	if err == nil || copied {
		t.Errorf("symlink source: copied=%v err=%v", copied, err)
	}
	if _, err := os.Lstat(filepath.Join(out, "linked.toml")); err == nil {
		t.Error("a symlink source was copied")
	}
}

// A hash of a file another account owns stops at the limit a copy has: a
// file beyond it yields no checksum, by path and through the directory.
func TestHashingStopsAtTheCopyLimit(t *testing.T) {
	_, live, _ := setup(t, "x")
	config := filepath.Dir(live)
	d := openDir(t, live)
	big := filepath.Join(config, "big")
	if err := os.WriteFile(big, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, maxCopy+1); err != nil {
		t.Fatal(err)
	}
	if got := FileSHA(big); got != "" {
		t.Errorf("a file over the limit was hashed by path: %q", got)
	}
	if got := d.SHA("big"); got != "" {
		t.Errorf("a file over the limit was hashed through the directory: %q", got)
	}
	// exactly at the limit is still hashed, and both ways agree
	if err := os.Truncate(big, maxCopy); err != nil {
		t.Fatal(err)
	}
	if got := FileSHA(big); got == "" || got != d.SHA("big") {
		t.Errorf("a file at the limit: %q", got)
	}
}

// A symlink left at the path does not count as the directory, even one that
// leads back to it: the next walk would refuse the link.
func TestStillAtRefusesALinkBackToTheDirectory(t *testing.T) {
	_, live, _ := setup(t, "x")
	config := filepath.Dir(live)
	d := openDir(t, live)
	moved := config + ".moved"
	if err := os.Rename(config, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, config); err != nil {
		t.Fatal(err)
	}
	if d.StillAt() {
		t.Error("a symlink back to the opened directory was accepted")
	}
	if again, err := OpenDir(config); err == nil {
		again.Close()
		t.Error("the same path was opened through the symlink")
	} else if !strings.Contains(err.Error(), config+" is a symbolic link") {
		t.Errorf("the refusal does not name the link: %v", err)
	}
	os.Remove(config)
	if err := os.Rename(moved, config); err != nil {
		t.Fatal(err)
	}
	if !d.StillAt() {
		t.Error("the restored directory is still reported as replaced")
	}
}

// WriteFile replaces an entry through the directory descriptor: a symlink
// under the name is replaced and not followed, the file gets the mode asked
// for, and nothing temporary stays behind.
func TestWriteFileReplacesWithoutFollowing(t *testing.T) {
	_, live, _ := setup(t, "x")
	config := filepath.Dir(live)
	d := openDir(t, live)
	uid, gid := os.Geteuid(), os.Getegid()
	list := filepath.Join(config, "list")
	if err := d.WriteFile("list", []byte("one\n"), 0o644, uid, gid); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(list)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(list); string(got) != "one\n" || fi.Mode() != 0o644 {
		t.Errorf("written: %q %v", got, fi.Mode())
	}

	victim := filepath.Join(filepath.Dir(config), "victim")
	os.WriteFile(victim, []byte("do not change"), 0o600)
	os.Remove(list)
	if err := os.Symlink(victim, list); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteFile("list", []byte("two\n"), 0o644, uid, gid); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(list); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the symlink under the name was not replaced: %v", err)
	}
	if got, _ := os.ReadFile(list); string(got) != "two\n" {
		t.Errorf("replaced: %q", got)
	}
	if got, _ := os.ReadFile(victim); string(got) != "do not change" {
		t.Errorf("the file behind the symlink was written: %q", got)
	}
	// id-secp and list, no temporary file
	if entries, _ := os.ReadDir(config); len(entries) != 2 {
		t.Errorf("temporary files left: %v", entries)
	}
	if d.WriteFile("../list", nil, 0o644, uid, gid) == nil {
		t.Error("a path out of the directory was accepted")
	}
}
