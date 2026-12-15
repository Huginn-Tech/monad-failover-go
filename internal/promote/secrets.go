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

// toolFault looks a key tool up the way exec will and says what would let
// an account other than uid replace it, or put another one in front of it:
// the directory it is found in, the file behind any symlink, that file's
// directory, any directory above those, and any PATH entry that comes
// first. "" when nothing does, and when the tool is missing, which the
// command check reports.
func toolFault(name string, uid int) string { return toolFaultBelow(name, uid, "/") }

// toolFaultBelow is toolFault with the directory at which the walks towards
// the root end. It is "/" outside the test suite, whose own directories sit
// under a temporary one it cannot answer for.
func toolFaultBelow(name string, uid int, top string) string {
	hit, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	found := hit
	if abs, err := filepath.Abs(found); err == nil {
		found = abs
	}
	target, err := filepath.EvalSymlinks(found)
	if err != nil {
		return found + " cannot be resolved: " + err.Error()
	}
	for _, p := range []string{filepath.Dir(found), target, filepath.Dir(target)} {
		if fault := accessFault(p, uid, 0o022); fault != "" {
			return fault
		}
	}
	// Whoever can write to a directory above the tool can move the tree it
	// sits in aside and put another in its place. That includes a sticky
	// directory such as /tmp: a key tool does not belong under one.
	for _, dir := range []string{filepath.Dir(found), filepath.Dir(target)} {
		if fault := chainFault(dir, uid, top); fault != "" {
			return fault
		}
	}
	return earlierPathFault(name, hit, uid, top)
}

// chainFault applies accessFault to dir and to every directory above it, up
// to top.
func chainFault(dir string, uid int, top string) string {
	for {
		if fault := accessFault(dir, uid, 0o022); fault != "" {
			return fault
		}
		parent := filepath.Dir(dir)
		if dir == top || parent == dir {
			return ""
		}
		dir = parent
	}
}

// earlierPathFault looks at the PATH entries in front of the one the tool
// was found in, hit being what the lookup returned. exec resolves the name
// again on every call, so a directory there that another account can write
// to, or can create, lets that account put its own tool first between this
// check and the exec. An empty or relative entry is the current directory,
// wherever the run happens to be started.
func earlierPathFault(name, hit string, uid int, top string) string {
	for _, entry := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(entry) {
			return fmt.Sprintf("PATH has the empty or relative entry %q in front of it", ui.PrintableN(entry, 200))
		}
		if filepath.Join(entry, name) == hit {
			return ""
		}
		// What is not there yet can be created by whoever can write above it.
		dir := filepath.Clean(entry)
		for {
			if _, err := os.Stat(dir); err == nil {
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
		chains := []string{dir}
		if resolved, err := filepath.EvalSymlinks(dir); err == nil && resolved != dir {
			chains = append(chains, resolved)
		}
		for _, from := range chains {
			if fault := chainFault(from, uid, top); fault != "" {
				return "PATH lists " + ui.PrintableN(entry, 200) + " in front of it, and " + fault
			}
		}
	}
	return ""
}

// toolFinding is the refusal for the first key tool another account could
// replace; nil when there is none. The tools are found through root's PATH
// and handed the secrets, so whoever can swap one receives them. As root
// only: the test suite's stand-ins live in the repository.
func toolFinding(p paths.Paths) []string {
	if p.EUID != 0 || p.Sandbox {
		return nil
	}
	for _, tool := range keyTools {
		if fault := toolFault(tool, 0); fault != "" {
			return []string{
				tool + " could be replaced by an account other than root: " + fault + ".",
				"This run hands it the keystore password and the validator's secret keys;",
				"a tool another account can replace would receive them.",
				"The tool, its directory and every directory above it have to be root-owned and",
				"not writable by group or others (chown root:root, chmod go-w), and so does every",
				"PATH entry in front of the tool's: take out of PATH what is not.",
			}
		}
	}
	return nil
}

// checkKeyTools is the live run's stop for a replaceable key tool. A resume
// into a begun cutover is stopped as well: what is left to do there still
// hands the password to these tools, and the fix is one chown or chmod.
func (r *Run) checkKeyTools() error {
	f := toolFinding(r.p)
	if f == nil {
		return nil
	}
	next := "Nothing has been changed. Fix it, then re-run."
	if r.st.Get("cutover_started") == "1" {
		next = "The cutover had already begun; nothing more was changed. Fix it, then run: " + r.opt.Argv0 + " --resume"
	}
	return ui.Die(f[0], append(f[1:], next)...)
}

// dryRunKeyTools reports the same finding as a failed check.
func dryRunKeyTools(c *ui.Console, p paths.Paths) int {
	f := toolFinding(p)
	if f == nil {
		return 0
	}
	crossLines(c, f)
	return 1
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
func dryRunPassword(c *ui.Console, p paths.Paths) int {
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
	// A missing or replaceable tool is already a finding, and the second
	// must not be handed the password to find out more.
	if !monad.Have("monad-keystore") || toolFinding(p) != nil {
		return 0
	}
	if f := ownKeystoreFinding(monad.Tools{Password: pw, EnvFile: p.EnvFile}, p); f != nil {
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
