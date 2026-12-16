// Package monad wraps the Monad command-line tools the migration depends on:
// monad-keystore, monad-sign-name-record and monad-status. Commands are
// executed with argument vectors, never through a shell.
//
// The key tools take the keystore password and IKM as command-line flags,
// so those values are visible in /proc/<pid>/cmdline while a child runs.
// That is a property of the Monad CLI. What this package controls is that
// no output of a secret-bearing call reaches the run log: stdout is parsed
// or discarded and stderr is dropped, so an error path that echoed its
// arguments cannot persist them.
package monad

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/s0urledd/monad-failover-go/internal/nodeconf"
	"github.com/s0urledd/monad-failover-go/internal/place"
	"github.com/s0urledd/monad-failover-go/internal/rpcsync"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// scrub runs after every command that carried a secret on its argument
// vector. The strings built for exec are unreachable by then; a collection
// plus a return of free memory to the kernel takes them out of this
// process's address space where the allocator allows. It is a narrowing,
// not a guarantee: SECURITY.md says so.
func scrub() {
	runtime.GC()
	debug.FreeOSMemory()
}

// Have reports whether cmd is on PATH.
func Have(cmd string) bool {
	_, err := exec.LookPath(cmd)
	return err == nil
}

// Tools carries the keystore password for the key commands. The password
// is held as bytes so the caller can zero it when the run ends.
type Tools struct {
	Paths    map[string]string // key tool name to the absolute path it is run by
	Password []byte
	EnvFile  string // named in error messages
}

// command builds the call of a key tool by its absolute path, so PATH is not
// consulted. A tool without one is an error and is not run. The tool sees
// its plain name as argv[0].
func (t Tools) command(name string, args ...string) *exec.Cmd {
	path := t.Paths[name]
	cmd := &exec.Cmd{Path: path, Args: append([]string{name}, args...)}
	if !filepath.IsAbs(path) {
		cmd.Err = errors.New("no verified path for " + name)
	}
	return cmd
}

// ImportKey creates a keystore at path from the IKM. All output is discarded.
func (t Tools) ImportKey(ikm []byte, path string) error {
	cmd := t.command("monad-keystore", "import",
		"--ikm", string(ikm),
		"--keystore-path", path,
		"--password", string(t.Password))
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	err := cmd.Run()
	scrub()
	if err != nil {
		return ui.Die("monad-keystore import failed for "+path+".",
			"(Its output is suppressed so secrets can never reach the run log.)",
			"Check the keystore password in "+t.EnvFile+" and the IKM source, then re-run.")
	}
	return os.Chmod(path, 0o600)
}

// recoverOutMax bounds what is read from `monad-keystore recover`, whose
// real output is a few short lines.
const recoverOutMax = 64 * 1024

// RecoverPubkey returns the public key printed by `monad-keystore recover`
// for the keystore at path; "" when the tool fails, the line is absent, or
// what the line holds does not have the shape of a key.
func (t Tools) RecoverPubkey(path, keyType string) string {
	pr, pw, err := os.Pipe()
	if err != nil {
		return ""
	}
	cmd := t.command("monad-keystore", "recover",
		"--password", string(t.Password),
		"--keystore-path", path,
		"--key-type", keyType)
	cmd.Stdout, cmd.Stderr = pw, io.Discard
	// The output also carries the secret ("Keystore secret: ..."). It is read
	// into one fixed buffer: a buffer that grows leaves every outgrown copy
	// to the collector, unzeroed. Only the public key is copied out, and the
	// buffer is zeroed before returning.
	buf := make([]byte, recoverOutMax)
	defer scrub()
	defer ui.Zero(buf)
	startErr := cmd.Start()
	// The child holds its own copy of the write end. Ours has to go, or the
	// read below never sees the end of the output.
	pw.Close()
	if startErr != nil {
		pr.Close()
		return ""
	}
	n, whole := 0, false
	for n < len(buf) {
		m, readErr := pr.Read(buf[n:])
		n += m
		if readErr != nil {
			whole = readErr == io.EOF
			break
		}
	}
	// Output that fills the buffer is not a key listing: fail closed. With
	// the read end closed a child that is still writing ends, not hangs.
	pr.Close()
	if waitErr := cmd.Wait(); waitErr != nil || !whole {
		return ""
	}
	key := pubkeyIn(buf[:n], keyType)
	if !pubkeyRe.MatchString(key) {
		return ""
	}
	return key
}

// pubkeyRe is the shape of a public key in `monad-keystore recover` output:
// hex, with or without 0x, from 32 bytes (the shortest key form) to 96 (the
// longest). The compressed keys the tool prints today are 33 bytes for SECP
// and 48 for BLS. The line is another program's output and what is returned
// is shown in the plan, so anything else on it is no key.
var pubkeyRe = regexp.MustCompile(`^(0[xX])?[0-9a-fA-F]{64,192}$`)

// pubkeyIn returns the key from the public-key line of `monad-keystore
// recover` output for keyType, "" when the line is absent. Only that one
// field becomes a string; the secret on the next line stays in out.
func pubkeyIn(out []byte, keyType string) string {
	label := []byte("BLS public key")
	if keyType == "secp" {
		label = []byte("Secp public key")
	}
	for _, line := range bytes.Split(out, []byte("\n")) {
		if !ContainsFold(line, label) {
			continue
		}
		f := bytes.Fields(line)
		if len(f) == 0 {
			return ""
		}
		return string(f[len(f)-1])
	}
	return ""
}

// ContainsFold is a case-insensitive substring test that allocates nothing,
// so no lowercase copy of a line holding a secret is ever made.
func ContainsFold(line, label []byte) bool {
	for i := 0; i+len(label) <= len(line); i++ {
		if bytes.EqualFold(line[i:i+len(label)], label) {
			return true
		}
	}
	return false
}

// ErrBackupNotVerified is returned by ExportBackup when the tool ran but
// what it wrote is not a backup of the expected key.
var ErrBackupNotVerified = errors.New("the export is not a backup of the expected key")

// ExportBackup writes the official-format backup of the keystore at path to
// out, atomically: the tool's output goes to a uniquely named temporary file
// and is renamed into place only once it has been read back and found to
// hold a valid IKM and the public key wantPub. A failure never leaves a
// truncated file or another key's backup under the final name.
func (t Tools) ExportBackup(path, keyType, out, wantPub string) error {
	if err := place.PrivateDir(filepath.Dir(out)); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(out), ".key-backup-*")
	if err != nil {
		return err
	}
	partial := f.Name()
	defer os.Remove(partial)
	cmd := t.command("monad-keystore", "recover",
		"--password", string(t.Password),
		"--keystore-path", path,
		"--key-type", keyType)
	cmd.Stdout, cmd.Stderr = f, io.Discard
	runErr := cmd.Run()
	scrub()
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	if runErr != nil || closeErr != nil {
		os.Remove(partial)
		if runErr != nil {
			return runErr
		}
		return closeErr
	}
	if err := verifyBackup(partial, keyType, wantPub); err != nil {
		os.Remove(partial)
		return err
	}
	if err := os.Rename(partial, out); err != nil {
		os.Remove(partial)
		return err
	}
	return place.SyncDir(filepath.Dir(out))
}

// verifyBackup reads an export back before it takes the final name. The
// operator is told to store that file off the server; a file without a
// usable secret, or one that lists another key, must never be the one
// stored. The file buffer is zeroed before returning.
func verifyBackup(file, keyType, wantPub string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	defer ui.Zero(data)
	raw := nodeconf.IKMFromBackup(data)
	ikm, ok := nodeconf.ValidateIKM(raw)
	ui.Zero(raw)
	ui.Zero(ikm)
	if !ok || wantPub == "" || pubkeyIn(data, keyType) != wantPub {
		return ErrBackupNotVerified
	}
	return nil
}

// SignNameRecord runs the signer with the standard P2P ports and returns its
// stdout. stderr is dropped: the call carries the password on argv.
func (t Tools) SignNameRecord(ip, seq, keystorePath string, legacyUDP bool) (string, error) {
	// No --node-config on purpose: with it the signer reads the seq from the
	// current node.toml (stale on a fresh full node) and ignores the argument.
	cmd := t.command("monad-sign-name-record",
		"--ip", ip,
		"--tcp-port", "8000",
		"--authenticated-udp-port", "8001",
		"--self-record-seq-num", seq,
		"--keystore-path", keystorePath,
		"--password", string(t.Password))
	if legacyUDP {
		cmd.Args = append(cmd.Args, "--udp-port", "8000")
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, io.Discard
	err := cmd.Run()
	scrub()
	if err != nil {
		return "", ui.Die("monad-sign-name-record failed.",
			"(Its error output is suppressed so secrets can never reach the run log.)",
			"Check the keystore password in "+t.EnvFile+" and the monad version, then re-run.")
	}
	return out.String(), nil
}

// Status returns a usable verdict, including explicit negative readings.
// When ok is false the caller must check sync independently over RPC.
func Status() (status, blockDiff string, ok bool) { return StatusWithin(30 * time.Second) }

func StatusWithin(limit time.Duration) (status, blockDiff string, ok bool) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "monad-status")
	cmd.WaitDelay = 5 * time.Second // for a child that keeps the output open
	if os.Geteuid() == 0 {
		if err := asMonad(cmd); err != nil {
			return "", "", false
		}
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, io.Discard
	err := cmd.Run()
	for _, line := range strings.Split(out.String(), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch {
		case f[0] == "status:" && status == "":
			status = f[1]
		case f[0] == "blockDifference:" && blockDiff == "":
			blockDiff = f[1]
		}
	}
	// A missing external head can become zero in monad-status, which
	// reports even a huge negative difference as in-sync (diff < 10).
	diff, parseErr := strconv.ParseInt(blockDiff, 10, 64)
	switch {
	case status == "out-of-sync" || status == "syncing" || status == "not-running":
		return status, blockDiff, true
	case blockDiff == "n/a" || (parseErr == nil && diff >= 10):
		return "out-of-sync", blockDiff, true
	case err != nil || status != "in-sync" || parseErr != nil || diff < -rpcsync.DefaultMaxAhead:
		return "", "", false
	default:
		return status, blockDiff, true
	}
}

// asMonad makes cmd run as the monad account, in a session of its own so
// that it has no hold on root's terminal. monad-status sources .env, which
// that account owns: as root it would run whatever is written there.
func asMonad(cmd *exec.Cmd) error {
	uid, gid, err := MonadIDs()
	if err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)},
		Setsid:     true,
	}
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), "HOME=/")
	return nil
}

var errNoMonadUser = errors.New("monad user not found")

// MonadIDs returns the uid and gid of the monad service account.
func MonadIDs() (int, int, error) {
	uid, gid, ok := monadIDs()
	if !ok {
		return 0, 0, errNoMonadUser
	}
	return uid, gid, nil
}
