// Package state keeps the resume record of a live run.
//
// A resume reads this record back and acts on it as root: it names the
// sequence to sign, the IP to publish and the directory a failed step points
// the operator at. Whoever can write it can steer the run, so it lives in a
// root-owned directory, every field is validated against a narrow shape
// before use, and nothing an unprivileged user could have staged (a symlink,
// a loose directory, a foreign owner) is accepted.
//
// The on-disk format is a plain key=value file.
package state

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// DefaultDir is where a live run keeps its state.
const DefaultDir = "/var/lib/monad-failover"

// Dir is the resolved state layout.
type Dir struct {
	Root    string
	File    string
	Staging string
	Lock    string

	SecpNew string
	BlsNew  string
	TomlNew string
}

// Resolve lays the state out under root.
func Resolve(root string) Dir {
	d := Dir{Root: root}
	d.File = filepath.Join(root, "state")
	d.Staging = filepath.Join(root, "staging")
	d.Lock = filepath.Join(root, ".lock")
	d.SecpNew = filepath.Join(d.Staging, "id-secp.new")
	d.BlsNew = filepath.Join(d.Staging, "id-bls.new")
	d.TomlNew = filepath.Join(d.Staging, "node.toml.new")
	return d
}

// LegacyDir is a state location older releases used. It is under MONAD_HOME,
// which the monad service account can write, so it is refused, never read.
func LegacyDir(monadHome string) string { return filepath.Join(monadHome, ".monad-failover") }

// RefuseLegacy stops the run if an old-layout state file exists.
func RefuseLegacy(monadHome, backupRoot string) error {
	legacy := LegacyDir(monadHome)
	for _, f := range []string{filepath.Join(legacy, "state"), filepath.Join(legacy, "promote", "state")} {
		if _, err := os.Lstat(f); err == nil {
			return ui.Die(
				"Found state from an older version at "+f+".",
				"That path is under "+monadHome+" and writable by the monad service",
				"account, so it is not trusted and is not migrated automatically.",
				"Preserve it for inspection; follow docs/recovery.md before removing old state.",
				"If a previous run was interrupted, restore this node from "+backupRoot,
				"and start a fresh run rather than resuming from it.")
		}
	}
	return nil
}

func modeBits(fi fs.FileInfo) uint32 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint32(st.Mode) & 0o7777
	}
	return uint32(fi.Mode().Perm())
}

func ownerUID(fi fs.FileInfo) (uint32, bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid, true
	}
	return 0, false
}

// Secure creates the state and staging directories at 0700 when absent and
// refuses anything that is not exactly what a previous run of this tool
// would have left: a symlink standing in for a directory or the file, a
// directory whose mode is not 0700, or (as root) a foreign owner. An
// existing directory is never repaired and then trusted.
func (d Dir) Secure(euid int, backupRoot string) error {
	if fi, err := os.Lstat(d.Root); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return ui.Die(d.Root+" is a symlink; refusing to use it.",
			"Remove it and re-run so the directory is created directly.")
	}
	if _, err := os.Stat(d.Root); err != nil {
		if err := os.MkdirAll(d.Root, 0o700); err != nil {
			return ui.Die("Could not create " + d.Root)
		}
	}
	fi, err := os.Stat(d.Root)
	if err != nil {
		return ui.Die("Could not create " + d.Root)
	}
	if m := modeBits(fi); m != 0o700 {
		return ui.Die(fmt.Sprintf("%s has mode %o, not 700; refusing to use it.", d.Root, m),
			"It may have been writable by another user, so its contents are not",
			"trusted. Keep the state for recovery; see docs/recovery.md.")
	}
	if euid == 0 {
		if uid, ok := ownerUID(fi); ok && uid != 0 {
			return ui.Die(fmt.Sprintf("%s is owned by uid %d, not root; refusing to use it.", d.Root, uid),
				"Resume state must not be writable by the monad service account.",
				"Keep the state for recovery; see docs/recovery.md before changing this directory.")
		}
	}

	if fi, err := os.Lstat(d.File); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return ui.Die(d.File+" is a symlink; refusing to read or write through it.",
			"Remove it. If a run was interrupted, restore this node from",
			backupRoot+" and start a fresh run.")
	}
	if fi, err := os.Lstat(d.Staging); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return ui.Die(d.Staging+" is a symlink; refusing to use it.", "Remove it and re-run.")
	}
	if _, err := os.Stat(d.Staging); err != nil {
		if err := os.MkdirAll(d.Staging, 0o700); err != nil {
			return ui.Die("Could not create " + d.Staging)
		}
	}
	if fi, err := os.Stat(d.Staging); err == nil && euid == 0 {
		if uid, ok := ownerUID(fi); !ok || uid != 0 {
			return ui.Die(d.Staging + " is not owned by root; refusing to use it.")
		}
	}
	if fi, err := os.Stat(d.Staging); err != nil || modeBits(fi) != 0o700 {
		return ui.Die(d.Staging + " is not mode 700; refusing to use it. Remove it and re-run.")
	}

	if fi, err := os.Lstat(d.File); err == nil {
		if !fi.Mode().IsRegular() {
			return ui.Die(d.File + " is not a regular file; refusing to use it.")
		}
		if euid == 0 {
			if uid, ok := ownerUID(fi); ok && uid != 0 {
				return ui.Die(fmt.Sprintf("%s is owned by uid %d, not root; refusing to use it.", d.File, uid),
					"Remove it and start a fresh run.")
			}
		}
		// Narrow only, never widen: defence in depth behind the 0700 directory.
		_ = os.Chmod(d.File, 0o600)
	}
	return nil
}

// RunLock is the exclusive lock held for the life of the process. Keep the
// returned value reachable: the descriptor is released when it is closed.
type RunLock struct{ f *os.File }

// AcquireLock takes the run lock without blocking. A second run is refused
// before it has read or written anything.
func (d Dir) AcquireLock() (*RunLock, error) {
	f, err := os.OpenFile(d.Lock, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, ui.Die("Could not open the run lock at " + d.Lock)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, ui.Die("Another monad-failover run is already in progress on this host.",
			"Nothing has been read or changed by this invocation.",
			"Wait for it to finish, or check for a stuck run:  fuser -v "+d.Lock)
	}
	return &RunLock{f: f}, nil
}

// Release drops the lock. Process exit does the same.
func (l *RunLock) Release() {
	if l != nil && l.f != nil {
		l.f.Close()
		l.f = nil
	}
}

// Store reads and writes the key=value record.
type Store struct {
	dir Dir
}

func (d Dir) Store() Store { return Store{dir: d} }

// Exists reports whether a state file is present.
func (s Store) Exists() bool {
	fi, err := os.Lstat(s.dir.File)
	return err == nil && fi.Mode().IsRegular()
}

// lines returns the records; a file that is not there yet has none.
func (s Store) lines() ([]string, error) {
	b, err := os.ReadFile(s.dir.File)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n"), nil
}

func (s Store) unreadable(err error) error {
	return ui.Die("Could not read "+s.dir.File+": "+err.Error(),
		"It was left as it is; see docs/recovery.md.")
}

// Get returns the value stored under key, "" when absent. A duplicated key
// yields every value joined by newlines, which no field shape accepts, so a
// tampered file with repeated keys is refused by validation rather than
// silently read as its first line.
func (s Store) Get(key string) string {
	var vals []string
	lines, _ := s.lines()
	for _, l := range lines {
		if strings.HasPrefix(l, key+"=") {
			vals = append(vals, strings.TrimPrefix(l, key+"="))
		}
	}
	return strings.Join(vals, "\n")
}

// Set records one key=value pair; see SetAll.
func (s Store) Set(key, value string) error { return s.SetAll([2]string{key, value}) }

// SetAll records the pairs in one atomic write: after a crash the file holds
// all of them or none. It is written to a temporary name created inside the
// root-only directory (never a predictable path) and renamed over the old one.
func (s Store) SetAll(pairs ...[2]string) error {
	// Writing over a record that could not be read would lose it.
	lines, err := s.lines()
	if err != nil {
		return s.unreadable(err)
	}
	for _, p := range pairs {
		// One of these would be read back as another key or another value.
		if p[0] == "" || strings.ContainsAny(p[0], "=\n") || strings.Contains(p[1], "\n") {
			return ui.Die(fmt.Sprintf("Refusing to record an unusable value for %q in the state file.", p[0]))
		}
		lines = put(lines, p[0], p[1])
	}
	failed := ui.Die("Could not write to " + s.dir.Root)
	tmp, err := os.CreateTemp(s.dir.Root, ".state.*")
	if err != nil {
		return failed
	}
	name := tmp.Name()
	_, err = tmp.WriteString(strings.Join(lines, "\n") + "\n")
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		_ = os.Chmod(name, 0o600)
		err = os.Rename(name, s.dir.File)
	}
	if err != nil {
		os.Remove(name)
		return failed
	}
	dir, err := os.Open(s.dir.Root)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// put sets key in lines: in place, or at the end when it is new. A repeated
// key is reduced to one line.
func put(lines []string, key, value string) []string {
	var out []string
	done := false
	for _, l := range lines {
		switch {
		case l == "":
		case !strings.HasPrefix(l, key+"="):
			out = append(out, l)
		case !done:
			out = append(out, key+"="+value)
			done = true
		}
	}
	if !done {
		out = append(out, key+"="+value)
	}
	return out
}

// Clear removes the state file.
func (s Store) Clear() { _ = os.Remove(s.dir.File) }

// CompletedStep reports whether the recorded last_step is a valid step at or
// past n.
func (s Store) CompletedStep(n int) bool {
	v := s.Get("last_step")
	if !stepRe.MatchString(v) {
		return false
	}
	c, _ := strconv.Atoi(v)
	return c >= n
}

// ── field validation ────────────────────────────────────────────────

var (
	stepRe    = regexp.MustCompile(`^[1-8]$`)
	sha64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	optSha64  = regexp.MustCompile(`^([0-9a-f]{64})?$`)
	flagRe    = regexp.MustCompile(`^1?$`)
	networkRe = regexp.MustCompile(`^(mainnet|testnet)?$`)
	digitsRe  = regexp.MustCompile(`^[0-9]*$`)
	alnumRe   = regexp.MustCompile(`^[0-9A-Za-z]*$`)
	addrRe    = regexp.MustCompile(`^([0-9.]+:[0-9]+)?$`)
	portOptRe = regexp.MustCompile(`^[0-9]{0,5}$`)
	benRe     = regexp.MustCompile(`^(0x[0-9A-Fa-f]{40})?$`)
	ipOptRe   = regexp.MustCompile(`^([0-9]{1,3}(\.[0-9]{1,3}){3})?$`)
	pathRe    = regexp.MustCompile(`^[A-Za-z0-9._/-]*$`)

	// Plan fields: shown to the operator at cutover, never acted on. They
	// are still held to the shapes the run writes, so a tampered file
	// cannot put arbitrary text in front of the confirmation.
	shownRe      = regexp.MustCompile(`^[^\p{Cc}]{0,64}$`)
	sourceRe     = regexp.MustCompile(`^(flag|entered|detected|kept from node\.toml|suggested by the snapshot)?$`)
	snapStatusRe = regexp.MustCompile(`^(found|no-record|not-listed|bls-mismatch|unavailable)?$`)
	snapNoteRe   = regexp.MustCompile(`^[A-Za-z0-9 ,.'_-]{0,120}$`)
)

// refuse is the answer to a state file that cannot be trusted. What is safe
// next depends on whether the validator has already run on this server, which
// such a file cannot tell: it points to the recovery document and never
// tells the operator to restore the node or remove the file.
func (s Store) refuse(msg, backupRoot string) error {
	return ui.Die(msg,
		"Refusing to act on it. Keep "+s.dir.File+" and follow docs/recovery.md:",
		"what is safe now depends on whether the validator has already run on this server.",
		"Any backup of this node's previous identity is under "+backupRoot+".")
}

// check refuses a value whose shape is wrong. Every field reaches a config
// file, a signed record, a path or a command line, so the shapes are narrow.
func (s Store) check(key, val string, shape *regexp.Regexp, backupRoot string) error {
	if shape.MatchString(val) {
		return nil
	}
	return s.refuse("State file is corrupt or was tampered with: '"+key+"' holds an unexpected value.", backupRoot)
}

// CheckLastStep validates last_step as a closed 1..8 range: an out-of-range
// value would satisfy every completed-step check and skip the migration to a
// fake completion.
func (s Store) CheckLastStep(val, backupRoot string) error {
	return s.check("last_step", val, stepRe, backupRoot)
}

// ValidateConsistency enforces the cross-field rules before both the resume
// path and the fresh-run decision, so a tampered or truncated file slips past
// neither.
func (s Store) ValidateConsistency(backupRoot string) error {
	if !s.Exists() {
		return nil
	}
	// Get reads an unreadable file as empty, which would look like no run.
	if _, err := s.lines(); err != nil {
		return s.unreadable(err)
	}
	for _, key := range []string{"cutover_started", "rpc_inactive", "rpc_absent", "backups_exported", "sync_skipped"} {
		if err := s.check(key, s.Get(key), flagRe, backupRoot); err != nil {
			return err
		}
	}
	missing := false
	for _, key := range []string{"staged_secp_sha", "staged_bls_sha", "staged_toml_sha"} {
		v := s.Get(key)
		if err := s.check(key, v, optSha64, backupRoot); err != nil {
			return err
		}
		missing = missing || v == ""
	}
	last := s.Get("last_step")
	if last != "" {
		if err := s.CheckLastStep(last, backupRoot); err != nil {
			return err
		}
	}

	started := s.Get("cutover_started") == "1"
	switch {
	case started && last != "6" && last != "7" && last != "8":
		return s.refuse("State file is inconsistent: cutover is marked started but last_step is '"+last+"'.", backupRoot)
	case started && missing:
		return s.refuse("State file is inconsistent: cutover is marked started but a staged checksum is missing.", backupRoot)
	case !started && (last == "7" || last == "8"):
		return s.refuse("State file is inconsistent: it reached step "+last+" but cutover is not marked started.", backupRoot)
	}
	return nil
}

// Resume is the validated content of a state file at resume time.
type Resume struct {
	LastStep       int
	Network        string
	NewSeq         string
	SecpPub        string
	BlsPub         string
	IP             string
	SelfAddress    string
	SelfSig        string
	SelfSeq        string
	SelfAuthPort   string
	Beneficiary    string
	BackupDir      string
	CutoverStarted bool
	StagedSecpSha  string
	StagedBlsSha   string
	StagedTomlSha  string

	// shown again in the plan on resume
	NodeName       string
	DetectedIP     string
	IPSource       string
	BenSource      string
	SeqSource      string
	NameSource     string
	SnapshotStatus string
	SnapshotName   string
	SnapshotSeq    string
	SnapshotNote   string
}

// ErrNoPreviousRun is returned by LoadResume when there is nothing to resume.
var ErrNoPreviousRun = errors.New("no previous run")

// LoadResume reads and validates every field a resume acts on. Presence is
// step-dependent: a blank field past the step that writes it means the file
// was truncated or tampered with.
func (s Store) LoadResume(backupRoot string, validIPv4 func(string) bool) (Resume, error) {
	var r Resume
	last := s.Get("last_step")
	if last == "" {
		return r, ErrNoPreviousRun
	}
	if err := s.CheckLastStep(last, backupRoot); err != nil {
		return r, err
	}
	r.LastStep, _ = strconv.Atoi(last)

	// from is the step that writes the field, 0 for one that may be empty.
	var started string
	for _, f := range []struct {
		key   string
		dst   *string
		shape *regexp.Regexp
		from  int
	}{
		{"network", &r.Network, networkRe, 2},
		{"backup_dir", &r.BackupDir, pathRe, 0},
		{"secp_pub", &r.SecpPub, alnumRe, 4},
		{"bls_pub", &r.BlsPub, alnumRe, 4},
		{"staged_secp_sha", &r.StagedSecpSha, optSha64, 0},
		{"staged_bls_sha", &r.StagedBlsSha, optSha64, 0},
		{"new_seq", &r.NewSeq, digitsRe, 5},
		{"beneficiary", &r.Beneficiary, benRe, 0},
		{"ip", &r.IP, ipOptRe, 6},
		{"self_address", &r.SelfAddress, addrRe, 6},
		{"self_sig", &r.SelfSig, alnumRe, 6},
		{"self_seq", &r.SelfSeq, digitsRe, 6},
		{"self_auth_port", &r.SelfAuthPort, portOptRe, 6},
		{"staged_toml_sha", &r.StagedTomlSha, optSha64, 0},
		{"cutover_started", &started, flagRe, 0},
		{"node_name", &r.NodeName, shownRe, 0},
		{"detected_ip", &r.DetectedIP, ipOptRe, 0},
		{"ip_source", &r.IPSource, sourceRe, 0},
		{"ben_source", &r.BenSource, sourceRe, 0},
		{"seq_source", &r.SeqSource, sourceRe, 0},
		{"name_source", &r.NameSource, sourceRe, 0},
		{"snapshot_status", &r.SnapshotStatus, snapStatusRe, 0},
		{"snapshot_name", &r.SnapshotName, shownRe, 0},
		{"snapshot_seq", &r.SnapshotSeq, digitsRe, 0},
		{"snapshot_note", &r.SnapshotNote, snapNoteRe, 0},
	} {
		*f.dst = s.Get(f.key)
		if err := s.check(f.key, *f.dst, f.shape, backupRoot); err != nil {
			return r, err
		}
		if *f.dst == "" && f.from > 0 && r.LastStep >= f.from {
			return r, s.refuse("State file is incomplete: '"+f.key+"' is empty but the run had reached step "+last+".", backupRoot)
		}
	}
	r.CutoverStarted = started == "1"
	if r.IP != "" && !validIPv4(r.IP) {
		return r, s.refuse("State file is corrupt or was tampered with: 'ip' is not a valid IPv4 address.", backupRoot)
	}
	// backup_dir is shown as the place to restore from; a tampered value would
	// send the operator to an attacker-chosen path.
	if r.BackupDir != "" && (strings.Contains(r.BackupDir, "..") || !strings.HasPrefix(r.BackupDir, backupRoot+"/")) {
		return r, s.refuse("State file is corrupt or was tampered with: 'backup_dir' is not under "+backupRoot+".", backupRoot)
	}
	return r, nil
}

// Sha64 reports whether v is a lowercase hex SHA-256.
func Sha64(v string) bool { return sha64Re.MatchString(v) }
