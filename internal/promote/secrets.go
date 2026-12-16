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
	path, err := exec.LookPath(name)
	if err == nil {
		path, err = filepath.Abs(path)
	}
	if err == nil {
		path, err = filepath.EvalSymlinks(path)
	}
	if err != nil {
		return "", []string{"Missing command: " + name + " (" + err.Error() + ")"}
	}
	if p.EUID != 0 || p.Sandbox {
		return path, nil
	}
	if fault := toolFault(path, 0, "/"); fault != "" {
		return "", []string{
			name + " could be replaced by an account other than root: " + fault + ".",
			"It receives the keystore password and the validator's secret keys. The file and",
			"every directory above it have to be root-owned and not writable by group or",
			"others (chown root:root, chmod go-w).",
		}
	}
	return path, nil
}

// toolFault says what would let an account other than uid replace the file
// at path, a path without symlinks; "" when nothing does. Whoever can write
// to a directory above it can move the tree aside and put another in its
// place, so each one counts up to top, a sticky one such as /tmp too. top is
// "/" outside the test suite.
func toolFault(path string, uid int, top string) string {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return path + " is not a regular file"
	}
	for p := path; ; p = filepath.Dir(p) {
		if fault := accessFault(p, uid, 0o022); fault != "" {
			return fault
		}
		if p == top || p == "/" {
			return ""
		}
	}
}

// findKeyTools is the live run's stop for a key tool that is missing or
// replaceable. A resume into a begun cutover is stopped as well: what is
// left to do there still hands the password to these tools.
func (r *Run) findKeyTools() error {
	r.tools.Paths = map[string]string{}
	for _, name := range keyTools {
		path, f := keyTool(r.p, name)
		if f != nil {
			next := "Nothing has been changed. Fix it, then re-run."
			if r.st.Get("cutover_started") == "1" {
				next = "The cutover had already begun; nothing more was changed. Fix it, then run: " + r.opt.Argv0 + " --resume"
			}
			return ui.Die(f[0], append(f[1:], next)...)
		}
		r.tools.Paths[name] = path
	}
	return nil
}

// ── the keystore password ────────────────────────────────────────────

// passwordFinding is the refusal for a .env that is not a plain small file,
// or for a KEYSTORE_PASSWORD line that can be read two ways; nil when the
// variable is simply not set.
func passwordFinding(envFile string) []string {
	if why := nodeconf.EnvFileProblem(envFile); why != "" {
		return []string{
			"Cannot read " + envFile + ": " + why + ".",
			"The file belongs to the monad account and is read here as root: it has to be a",
			"regular file, not a symbolic link, of at most 1 MiB.",
		}
	}
	why := nodeconf.KeystorePasswordProblem(envFile)
	if why == "" {
		return nil
	}
	return []string{
		"KEYSTORE_PASSWORD in " + envFile + " cannot be used: " + why + ".",
		"The node's services read the same file, and this tool must read the same value",
		"they do. Keep one KEYSTORE_PASSWORD line, at the start of a line, with nothing",
		"after the value.",
	}
}

// noPassword is the live run's stop when .env yields no usable password. It
// is reached before the state is consulted, so also on a resume into a
// begun cutover, where the services are down and files may be placed: the
// refusal says which of the two it is, and what to run next.
func (r *Run) noPassword() error {
	next := "Nothing has been changed. Fix the file, then re-run."
	if r.st.Get("cutover_started") == "1" {
		next = "The cutover had already begun; nothing more was changed. Fix the file, then run: " + r.opt.Argv0 + " --resume"
	}
	if f := passwordFinding(r.p.EnvFile); f != nil {
		return ui.Die(f[0], append(f[1:], next)...)
	}
	return ui.Die("KEYSTORE_PASSWORD not set in "+r.p.EnvFile, next)
}

// ownKeystoreFinding opens the node's own keystores with the password as
// this tool parsed it; nil when both open. This tool takes one line of .env
// literally, while the services read the file through a shell or systemd,
// which treat quotes, blanks and repeated lines differently. The validator
// keys are imported under the parsed value: if it is not the one the node
// uses, the node cannot open them after the cutover, when the old validator
// is already stopped. The keys the node runs with today are the proof.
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
			"The node's services read the same file, and this tool must read the same value",
			"they do: the validator keys are stored under it. Check " + p.EnvFile,
			"for duplicate KEYSTORE_PASSWORD lines, quotes or trailing spaces, and that",
			"monad-keystore itself works.",
		}
	}
	return nil
}

// checkOwnKeystores runs before anything is staged, and on a resume for as
// long as the cutover has not begun. After that the live keys are the
// migrated ones, which checkPassword reopens.
func (r *Run) checkOwnKeystores() error {
	if r.st.Get("cutover_started") == "1" {
		return nil
	}
	if f := ownKeystoreFinding(r.tools, r.p); f != nil {
		return ui.Die(f[0], append(f[1:], "Nothing on this node has been changed.")...)
	}
	return nil
}

// dryRunPassword is the dry run's reading of .env: the value must be usable
// and must open the node's own keystores. Returns the number of failures.
func dryRunPassword(c *ui.Console, p paths.Paths, tools monad.Tools) int {
	pw := nodeconf.LoadKeystorePassword(p.EnvFile)
	defer ui.Zero(pw)
	if len(pw) == 0 {
		if f := passwordFinding(p.EnvFile); f != nil {
			crossLines(c, f)
		} else {
			c.Cross("KEYSTORE_PASSWORD not set in " + p.EnvFile)
		}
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

// warnBackupAccess warns when the validator's backup files, or the
// directory holding them, can be reached by an account other than the one
// running the tool (root, outside the test suite). The files are the secret
// keys in plaintext and the tool reads them wherever the operator keeps
// them, so this is a warning and never a stop. Returns the warnings printed.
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
	c.Println("  These files are the validator's secret keys, unencrypted. In a directory that")
	c.Println("  holds nothing else, restrict them to root:")
	c.Println("      chown root:root " + dir + " " + strings.Join(files, " "))
	c.Println("      chmod 700 " + dir)
	c.Println("      chmod 600 " + strings.Join(files, " "))
	return 1
}

// ── manual IKM entry ─────────────────────────────────────────────────

// manualEntryAllowed refuses hidden IKM entry when stdin is not a terminal:
// there is no echo to turn off, and the prompt would promise an input that
// nothing hides. The test suite drives its prompts through a pipe and is
// exempt.
func (r *Run) manualEntryAllowed() error {
	if r.p.Sandbox || r.c.InputIsTerminal() {
		return nil
	}
	return ui.Die("Manual IKM entry needs an interactive terminal; the input here is not one and could not be hidden.",
		"Nothing on this node has been changed. Run from an interactive terminal, or use the",
		"key backup files: "+r.opt.Argv0+" --resume --backup-dir <dir>")
}
