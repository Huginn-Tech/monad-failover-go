// Package place moves confirmed staging files into the live config directory
// without ever leaving an unverified or half-written file behind.
package place

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/s0urledd/monad-failover-go/internal/state"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// FileSHA returns the lowercase hex SHA-256 of the regular file at path, ""
// when it is unreadable, a symlink, not a regular file or larger than a copy
// may be. The check is made on the open descriptor: a name can change
// between a look and the open.
func FileSHA(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxCopy {
		return ""
	}
	sum, err := sumCapped(f, path)
	if err != nil {
		return ""
	}
	return sum
}

// sumCapped hashes what r holds and fails beyond maxCopy bytes. The files
// hashed here can belong to another account, which could leave an endless
// one under the name: the limit that bounds a copy bounds the hash as well.
func sumCapped(r io.Reader, name string) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, maxCopy+1))
	if err != nil {
		return "", err
	}
	if n > maxCopy {
		return "", fmt.Errorf("%s is larger than %d bytes", name, maxCopy)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// tempName is the name a file is written under before it is renamed to
// name in the same directory.
func tempName(name string) string {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%s.mf-%d-%s", name, os.Getpid(), hex.EncodeToString(rnd[:]))
}

func isSymlink(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&fs.ModeSymlink != 0
}

func isRegular(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

// VerifyStagedOrPlaced allows a staged file to be placed only if it still
// matches the checksum recorded when it was created and confirmed, or if an
// earlier cutover attempt already moved exactly that content into place. The
// recorded checksum is never refreshed from disk: re-hashing here would
// launder a file modified after confirmation into the expected value.
func VerifyStagedOrPlaced(staged, live, want, label string) error {
	if !state.Sha64(want) {
		return ui.Die("No recorded checksum for "+label+" — refusing to place it.",
			"Start a fresh run so the staging steps re-create and record it.")
	}
	if isSymlink(staged) {
		return ui.Die(staged + " is a symlink — refusing to place it.")
	}
	if _, err := os.Lstat(staged); err == nil {
		if !isRegular(staged) {
			return ui.Die(staged + " is not a regular file — refusing to place it.")
		}
		if FileSHA(staged) != want {
			return ui.Die(label+" changed after it was prepared and confirmed.",
				"Refusing to swap it in. Nothing has been changed on the live node.",
				"Start a fresh run so the staging steps re-create it.")
		}
		return nil
	}
	// Gone from staging: it must already be in place from an earlier attempt.
	// The live file sits in a directory another account owns, so it is read
	// through a descriptor of that directory, not through its path.
	d, err := OpenDir(filepath.Dir(live))
	if err != nil {
		return ui.Die("Cannot read "+live+" — refusing to continue.", err.Error())
	}
	defer d.Close()
	sum, _, err := d.inspect(filepath.Base(live))
	if errors.Is(err, syscall.ELOOP) {
		return ui.Die(live + " is a symlink — refusing to continue.")
	}
	if err != nil || sum != want {
		return ui.Die("Staging files are missing — refusing to stop services.",
			label+" is neither staged nor already in place with the confirmed content.",
			"Start a fresh run so the import and configure steps re-create them.")
	}
	return nil
}

// ErrNotPlaced is returned when the copy or rename failed and nothing was
// changed; the caller adds the recovery instructions for its own stage.
var ErrNotPlaced = errors.New("could not place file")

// Verified copies a staged file into the live directory d under name.
//
// Staging is on the root-owned state filesystem, which is not necessarily
// the one holding the live config, and a rename across filesystems is a copy
// rather than an atomic operation. So the content is written into the
// destination directory first, re-checked there, and only then renamed: a
// rename within one directory, which is atomic. The destination directory
// belongs to the monad account, so the temporary file is created and
// written in ONE open with O_CREAT|O_EXCL at mode 0600. Creating it and
// then reopening it by name would leave a window in which the name could
// be replaced with a symlink; with O_EXCL the open simply fails if anything
// is already there. The live file is verified once more after the rename.
//
// O_EXCL guards the file name only. The directory itself could be moved
// aside and its path left as a symlink, so every step here (create, check,
// rename, re-check, fsync) goes through the descriptor in d and none through
// a path.
//
// It returns (true, nil) when the file was already in place from an earlier
// attempt, (false, nil) when it was placed now, ErrNotPlaced when nothing
// changed, and a Fatal when the node must not be started.
func Verified(staged string, d *Dir, name, want, label, restoreFrom string) (already bool, err error) {
	return VerifiedOwned(staged, d, name, want, label, restoreFrom, os.Geteuid(), os.Getegid())
}

func VerifiedOwned(staged string, d *Dir, name, want, label, restoreFrom string, uid, gid int) (already bool, err error) {
	if _, statErr := os.Lstat(staged); statErr != nil {
		// Checksum and metadata come from one open, so both describe the
		// same file.
		sum, st, err := d.inspect(name)
		if errors.Is(err, syscall.ELOOP) {
			return false, ui.Die(d.join(name) + " is a symlink — refusing to continue.")
		}
		if err != nil || sum != want {
			return false, ui.Die(label + " is neither staged nor already in place with the confirmed content.")
		}
		if !ownedPrivate(st, uid, gid) {
			return false, fmt.Errorf("%s has unexpected ownership or permissions; services remain stopped", d.join(name))
		}
		return true, nil
	}

	tmp := tempName(name)

	src, err := os.Open(staged)
	if err != nil {
		return false, ErrNotPlaced
	}
	defer src.Close()
	dst, err := d.create(tmp)
	if err != nil {
		return false, ErrNotPlaced
	}
	if err := dst.Chown(uid, gid); err != nil {
		dst.Close()
		d.remove(tmp)
		return false, err
	}
	if err := dst.Chmod(0600); err != nil {
		dst.Close()
		d.remove(tmp)
		return false, err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		d.remove(tmp)
		return false, ErrNotPlaced
	}
	if err := dst.Sync(); err != nil {
		dst.Close()
		d.remove(tmp)
		return false, ErrNotPlaced
	}
	if err := dst.Close(); err != nil {
		d.remove(tmp)
		return false, ErrNotPlaced
	}
	if d.SHA(tmp) != want {
		d.remove(tmp)
		return false, ui.Die(label+" did not copy intact — refusing to place it.",
			"Nothing has been swapped. Start a fresh run.")
	}
	if err := d.rename(tmp, name); err != nil {
		d.remove(tmp)
		return false, ErrNotPlaced
	}
	if d.SHA(name) != want {
		return false, ui.Die(label+" does not match its confirmed checksum after placement.",
			"Do NOT start the services. Restore this node from "+restoreFrom+".")
	}
	if err := d.sync(); err != nil {
		return false, err
	}
	_ = os.Remove(staged)
	return false, nil
}

// CheckLive verifies one file in the live directory still matches what the
// cutover placed.
func CheckLive(d *Dir, name, want, label, restoreFrom string) error {
	if !state.Sha64(want) {
		return ui.Die("No recorded checksum for "+label+"; refusing to start the services.",
			"Restore this node from "+restoreFrom+" and start a fresh run.")
	}
	sum, _, err := d.inspect(name)
	if errors.Is(err, syscall.ELOOP) {
		return ui.Die(d.join(name) + " is a symlink; refusing to start the services.")
	}
	if err != nil || sum != want {
		return ui.Die(label+" no longer matches what the cutover placed.",
			"Refusing to start the services with an identity that changed since.",
			"Restore this node from "+restoreFrom+" and start a fresh run.")
	}
	return nil
}

// maxCopy bounds a copy out of a directory another account owns. A real
// node.toml, keystore or peers.toml is a few kilobytes.
const maxCopy = 16 << 20

// CopyPreserve copies src to dst keeping mode and timestamps, and ownership
// when the process may set it (as root). Used for the identity backup. The
// source may sit in a directory another account owns: it is opened once,
// without following a symlink or waiting on a FIFO, and everything known
// about it is read from that descriptor.
func CopyPreserve(src, dst string) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	return copyOut(in, dst, true)
}

// copyOut writes the open file in to dst through a temporary file beside
// dst. With keep the copy takes the source's mode, timestamps and owner;
// without, it stays a file of this process at mode 0600.
func copyOut(in *os.File, dst string, keep bool) error {
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", in.Name())
	}
	if fi.Size() > maxCopy {
		return fmt.Errorf("%s is larger than %d bytes", in.Name(), maxCopy)
	}
	mode := fs.FileMode(0o600)
	if keep {
		mode = fi.Mode().Perm()
	}
	out, err := os.CreateTemp(filepath.Dir(dst), ".identity-copy-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	defer os.Remove(tmp)
	if err := out.Chmod(mode); err != nil {
		out.Close()
		return err
	}
	// The size above is a first look; the reader holds a file that grows
	// during the copy to the same limit.
	n, err := io.Copy(out, io.LimitReader(in, maxCopy+1))
	if err != nil {
		out.Close()
		return err
	}
	if n > maxCopy {
		out.Close()
		return fmt.Errorf("%s is larger than %d bytes", in.Name(), maxCopy)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	if err := SyncDir(filepath.Dir(dst)); err != nil {
		return err
	}
	if !keep {
		return nil
	}
	_ = os.Chmod(dst, mode)
	_ = os.Chtimes(dst, fi.ModTime(), fi.ModTime())
	if st, ok := fi.Sys().(*syscallStat); ok {
		_ = os.Chown(dst, int(st.Uid), int(st.Gid))
	}
	return nil
}
