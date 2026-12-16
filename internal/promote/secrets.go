package promote

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/s0urledd/monad-failover-go/internal/monad"
	"github.com/s0urledd/monad-failover-go/internal/nodeconf"
	"github.com/s0urledd/monad-failover-go/internal/paths"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// The checks here are about where the secrets go: the tools that receive
// them, the password they are stored under, the files they are read from.
// The live preflight and the dry run share them. A finding is a headline
// followed by the lines printed under it.

// crossLines prints a finding as a failed dry-run check.
func crossLines(c *ui.Console, finding []string) {
	c.Cross(finding[0])
	for _, l := range finding[1:] {
		c.Println("  " + l)
	}
}

// accessFault says what lets another account reach path: an owner other
// than uid, or a permission bit of mask set for group or others. "" when
// neither applies.
func accessFault(path string, uid int, mask os.FileMode) string {
	fi, err := os.Stat(path)
	if err != nil {
		return err.Error()
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return path + ": owner unknown"
	}
	if int(st.Uid) != uid {
		want := "root"
		if uid != 0 {
			want = fmt.Sprintf("uid %d", uid)
		}
		return fmt.Sprintf("%s is owned by uid %d, not %s", path, st.Uid, want)
	}
	if perm := fi.Mode().Perm(); perm&mask != 0 {
		return fmt.Sprintf("%s is open to group or others (mode %o)", path, perm)
	}
	return ""
}

// ── the key tools ────────────────────────────────────────────────────

// keyTools receive the keystore password on their argument vector, and
// monad-keystore the IKM as well.
var keyTools = []string{"monad-keystore", "monad-sign-name-record"}

// keyTool looks a key tool up in PATH once and returns the real path of the
// file found, for every later call to run, or the finding that forbids using
// it. Neither PATH nor a symlink is consulted after this. The file is judged
// as root only: the test suite's stand-ins live in the repository.
func keyTool(p paths.Paths, name string) (path string, finding []string) {
	found, err := exec.LookPath(name)
	if err == nil {
		found, err = filepath.Abs(found)
	}
	if err == nil {
		path, err = filepath.EvalSymlinks(found)
	}
	if err != nil {
		return "", []string{"Missing command: " + name + " (" + err.Error() + ")"}
	}
	if p.EUID != 0 || p.Sandbox {
		return path, nil
	}
	if fault := toolFault(found, path, 0, "/"); fault != "" {
		return "", []string{
			name + " could be replaced by an account other than root: " + fault + ".",
			"It receives the keystore password and the validator's secret keys. The file, the",
			"directory of any link to it and every directory above them have to be root-owned",
			"and not writable by group or others (chown root:root, chmod go-w).",
		}
	}
	return path, nil
}

// toolFault says what would let an account other than uid choose what runs:
// replace the file at path, or the link at found that led to it; "" when
// nothing does. Whoever can write to a directory above either can move the
// tree aside and put another in its place, so each one counts up to top, a
// sticky one such as /tmp too. top is "/" outside the test suite.
func toolFault(found, path string, uid int, top string) string {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return path + " is not a regular file"
	}
	if fault := chainFault(path, uid, top); fault != "" {
		return fault
	}
	return chainFault(filepath.Dir(found), uid, top)
}

// chainFault applies accessFault to p and to every directory above it.
func chainFault(p string, uid int, top string) string {
	for ; ; p = filepath.Dir(p) {
		if fault := accessFault(p, uid, 0o022); fault != "" {
			return fault
		}
		if p == top || p == "/" {
			return ""
		}
	}
}

// systemDirs is where systemctl, journalctl, monad-status and what that
// script calls are looked for.
var systemDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// confinePath limits this process's PATH to the system directories and the
// key tools' own, so nothing root runs by name comes from a directory
// another account can write to.
func confinePath(p paths.Paths, tools map[string]string) {
	if p.EUID != 0 || p.Sandbox {
		return
	}
	dirs := systemDirs
	for _, name := range keyTools {
		if path := tools[name]; path != "" {
			dirs = append(dirs, filepath.Dir(path))
		}
	}
	os.Setenv("PATH", strings.Join(trustedDirs(dirs, 0, "/"), ":"))
}

// trustedDirs is dirs without those that are missing or that an account
// other than uid can write to.
func trustedDirs(dirs []string, uid int, top string) []string {
	var trusted []string
	for _, d := range dirs {
		if chainFault(d, uid, top) == "" {
			trusted = append(trusted, d)
		}
	}
	return trusted
}

// findKeyTools is the live run's stop for a key tool that is missing or
// replaceable. A resume into a begun cutover is stopped as well: what is
// left to do there still hands the password to these tools.
func (r *Run) findKeyTools() error {
	r.tools.Paths = map[string]string{}
	for _, name := range keyTools {
		path, f := keyTool(r.p, name)
		if f != nil {
			return r.refuse(f[0], f[1:]...)
		}
		r.tools.Paths[name] = path
	}
	confinePath(r.p, r.tools.Paths)
	return nil
}

// ── the keystore password ────────────────────────────────────────────

// passwordFinding says why .env yields no usable password: it is not a plain
// small file, the KEYSTORE_PASSWORD line can be read two ways, or there is
// none.
func passwordFinding(envFile string) []string {
	if why := nodeconf.EnvFileProblem(envFile); why != "" {
		return []string{
			"Cannot read " + envFile + ": " + why + ".",
			"It has to be a regular file, not a symbolic link, of at most 1 MiB.",
		}
	}
	why := nodeconf.KeystorePasswordProblem(envFile)
	if why == "" {
		return []string{"KEYSTORE_PASSWORD not set in " + envFile}
	}
	return []string{
		"KEYSTORE_PASSWORD in " + envFile + " cannot be used: " + why + ".",
		"The node's services read it too, and this tool must read the same value. Keep one",
		"KEYSTORE_PASSWORD line, at the start of a line, with nothing after the value.",
	}
}

// ownKeystoreFinding opens the node's own keystores with the password as
// this tool parsed it; nil when both open. A shell or systemd treats quotes,
// blanks and repeated lines of .env differently, and validator keys imported
// under another value than the node uses would not open after the cutover.
func ownKeystoreFinding(t monad.Tools, p paths.Paths) []string {
	for _, k := range []struct{ path, kind string }{{p.SecpKey, "secp"}, {p.BlsKey, "bls"}} {
		name := filepath.Base(k.path)
		if fi, err := os.Stat(k.path); err != nil || !fi.Mode().IsRegular() {
			return []string{"This node's own " + name + " is missing or not a regular file: " + k.path}
		}
		if t.RecoverPubkey(k.path, k.kind) != "" {
			continue
		}
		return []string{
			"KEYSTORE_PASSWORD as this tool reads it from " + p.EnvFile + " does not open this node's own " + name + ".",
			"The node's services read it too, and this tool must read the same value. Check for",
			"duplicate KEYSTORE_PASSWORD lines, quotes or trailing spaces, and that monad-keystore works.",
		}
	}
	return nil
}

// checkOwnKeystores runs before anything is staged, and on a resume for as
// long as the cutover has not begun. After that the live keys are the
// migrated ones, which checkPassword reopens.
func (r *Run) checkOwnKeystores() error {
	if r.begun() {
		return nil
	}
	if f := ownKeystoreFinding(r.tools, r.p); f != nil {
		return r.refuse(f[0], f[1:]...)
	}
	return nil
}

// dryRunPassword is the dry run's reading of .env: the value must be usable
// and must open the node's own keystores. Returns the number of failures.
func dryRunPassword(c *ui.Console, p paths.Paths, tools monad.Tools) int {
	pw := nodeconf.LoadKeystorePassword(p.EnvFile)
	defer ui.Zero(pw)
	if len(pw) == 0 {
		crossLines(c, passwordFinding(p.EnvFile))
		return 1
	}
	c.OK("KEYSTORE_PASSWORD set")
	// A missing or replaceable tool is already a finding and has no path: it
	// is not handed the password to find out more.
	if tools.Paths["monad-keystore"] == "" {
		return 0
	}
	tools.Password, tools.EnvFile = pw, p.EnvFile
	if f := ownKeystoreFinding(tools, p); f != nil {
		crossLines(c, f)
		return 1
	}
	c.OK("KEYSTORE_PASSWORD opens this node's id-secp and id-bls")
	return 0
}

// ── the operator's key backups ───────────────────────────────────────

// warnBackupAccess warns when the validator's plaintext key backups, or the
// directory holding them, can be reached by another account. The operator
// chose the place, so it never stops the run. Returns the warnings printed.
func warnBackupAccess(c *ui.Console, dir string, euid int) int {
	var files, faults []string
	for _, name := range []string{"secp-backup", "bls-backup"} {
		path := filepath.Join(dir, name)
		if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		files = append(files, path)
		if fault := accessFault(path, euid, 0o077); fault != "" {
			faults = append(faults, fault)
		}
	}
	if len(files) == 0 {
		return 0
	}
	if fault := accessFault(dir, euid, 0o077); fault != "" {
		faults = append([]string{fault}, faults...)
	}
	if len(faults) == 0 {
		return 0
	}
	c.Warn("The key backups in " + dir + " can be read by other accounts on this server:")
	for _, fault := range faults {
		c.Println("    " + fault)
	}
	c.Println("  They are the validator's secret keys, unencrypted. Keep them in a directory of their own:")
	c.Println("      chown root:root " + dir + " " + strings.Join(files, " "))
	c.Println("      chmod 700 " + dir)
	c.Println("      chmod 600 " + strings.Join(files, " "))
	return 1
}

// ── manual IKM entry ─────────────────────────────────────────────────

// manualEntryAllowed refuses IKM entry when stdin is not a terminal, where
// nothing could hide the input. The test suite drives its prompts through a
// pipe and is exempt.
func (r *Run) manualEntryAllowed() error {
	if r.p.Sandbox || r.c.InputIsTerminal() {
		return nil
	}
	return ui.Die("Manual IKM entry needs an interactive terminal; the input here is not one and could not be hidden.",
		"Nothing on this node has been changed. Run from an interactive terminal, or use the",
		"key backup files: "+r.opt.Argv0+" --resume --backup-dir <dir>")
}
