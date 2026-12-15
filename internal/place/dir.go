package place

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Rename is nil outside tests. A test sets it to simulate a rename failing
// mid-cutover: it is then called with the full paths instead of the rename
// on the directory descriptor.
var Rename func(oldpath, newpath string) error

// Dir is a directory held open by descriptor. The config directory belongs
// to the monad account, which can move it aside and leave a symlink at its
// path between any two steps of a run. A path would follow that link, and
// root would create files wherever it points. The descriptor keeps naming
// the directory that was opened, wherever its path leads later.
type Dir struct {
	fd   int
	path string
}

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

// openat retries an open that a signal interrupted, as package os does.
func openat(dirfd int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Openat(dirfd, name, flags, mode)
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

// OpenDir opens path one component at a time from the root and follows no
// symlink on the way: O_NOFOLLOW on the whole path would cover its last
// component only.
func OpenDir(path string) (*Dir, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Open("/", dirFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	cur := "/"
	for _, part := range strings.Split(abs, "/") {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		next, err := openat(fd, part, dirFlags, 0)
		syscall.Close(fd)
		if err == syscall.ELOOP || err == syscall.ENOTDIR {
			// The refusal names the component. Which of the two it is, is
			// looked up by path, for the wording alone.
			what := "not a directory"
			if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
				what = "a symbolic link"
			}
			return nil, fmt.Errorf("%s is %s", cur, what)
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: cur, Err: err}
		}
		fd = next
	}
	return &Dir{fd: fd, path: abs}, nil
}

// Close releases the descriptor.
func (d *Dir) Close() error {
	if d.fd < 0 {
		return nil
	}
	err := syscall.Close(d.fd)
	d.fd = -1
	return err
}

// StillAt reports whether the path the directory was opened at still leads
// to it. The node opens its files by path: if the path now leads elsewhere,
// what was written and verified here is not what the node would start from.
// The path is walked again the way OpenDir walks it: a symlink left on the
// way does not count, even one that leads back to this directory, because
// the next OpenDir would refuse it.
func (d *Dir) StillAt() bool {
	var held, now syscall.Stat_t
	if err := syscall.Fstat(d.fd, &held); err != nil {
		return false
	}
	again, err := OpenDir(d.path)
	if err != nil {
		return false
	}
	defer again.Close()
	if err := syscall.Fstat(again.fd, &now); err != nil {
		return false
	}
	return now.Dev == held.Dev && now.Ino == held.Ino
}

// join is the path an entry had when the directory was opened, for messages
// and for the test hook. Nothing is opened through it.
func (d *Dir) join(name string) string { return filepath.Join(d.path, name) }

// entryName accepts a plain file name only, so no call steps out of the
// directory.
func entryName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.Contains(name, "/")
}

// open opens the entry read-only and requires a regular file. A symlink is
// refused with ELOOP instead of followed, and O_NONBLOCK keeps a FIFO left
// under the name from holding the run. The metadata is read from the open
// descriptor, so it describes the file that is read, whatever the name leads
// to afterwards.
func (d *Dir) open(name string) (*os.File, *syscall.Stat_t, error) {
	if !entryName(name) {
		return nil, nil, fmt.Errorf("%q is not a file name", name)
	}
	fd, err := openat(d.fd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: d.join(name), Err: err}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		syscall.Close(fd)
		return nil, nil, &os.PathError{Op: "stat", Path: d.join(name), Err: err}
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		syscall.Close(fd)
		return nil, nil, fmt.Errorf("%s is not a regular file", d.join(name))
	}
	// The flag was for the open alone; a regular file is read blocking.
	_ = syscall.SetNonblock(fd, false)
	return os.NewFile(uintptr(fd), d.join(name)), &st, nil
}

// inspect hashes the entry and returns the metadata of the very file that
// was hashed.
func (d *Dir) inspect(name string) (string, *syscall.Stat_t, error) {
	f, st, err := d.open(name)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	if st.Size > maxCopy {
		return "", nil, fmt.Errorf("%s is larger than %d bytes", d.join(name), maxCopy)
	}
	sum, err := sumCapped(f, d.join(name))
	if err != nil {
		return "", nil, err
	}
	return sum, st, nil
}

// SHA returns the lowercase hex SHA-256 of the regular file name in the
// directory, "" when it is missing, unreadable, a symlink, anything else
// that is not a regular file, or larger than a copy may be.
func (d *Dir) SHA(name string) string {
	sum, _, _ := d.inspect(name)
	return sum
}

func ownedPrivate(st *syscall.Stat_t, uid, gid int) bool {
	return int(st.Uid) == uid && int(st.Gid) == gid && st.Mode&0o7777 == 0o600
}

// CheckMetadata is checked before unmasking, including on resume: the entry
// must be a regular file of this owner and group at mode 0600.
func (d *Dir) CheckMetadata(name string, uid, gid int) error {
	f, st, err := d.open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil {
		f.Close()
	}
	if err != nil || !ownedPrivate(st, uid, gid) {
		return fmt.Errorf("%s has unexpected ownership or permissions; services remain stopped", d.join(name))
	}
	return nil
}

// CopyPrivate copies the regular file name out of the directory to dst. The
// copy belongs to this process at mode 0600, whoever owned the source. It
// returns false and no error when the directory has no such entry.
func (d *Dir) CopyPrivate(name, dst string) (bool, error) {
	in, _, err := d.open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer in.Close()
	if err := copyOut(in, dst, false); err != nil {
		return false, err
	}
	return true, nil
}

// create makes a new file in the directory for writing. With O_EXCL and
// O_NOFOLLOW the open fails if anything, a symlink included, already has
// the name.
func (d *Dir) create(name string) (*os.File, error) {
	if !entryName(name) {
		return nil, fmt.Errorf("%q is not a file name", name)
	}
	fd, err := openat(d.fd, name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: d.join(name), Err: err}
	}
	return os.NewFile(uintptr(fd), d.join(name)), nil
}

// WriteFile puts data under name in the directory, replacing what is there.
// The content goes into a new file created with O_EXCL, which gets its mode
// and owner on the descriptor and is written through to disk before it is
// renamed over the name. No step goes through a path.
func (d *Dir) WriteFile(name string, data []byte, mode os.FileMode, uid, gid int) error {
	if !entryName(name) {
		return fmt.Errorf("%q is not a file name", name)
	}
	tmp := tempName(name)
	f, err := d.create(tmp)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Chown(uid, gid)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		// Not d.rename: its test hook stands in for the cutover's renames.
		err = syscall.Renameat(d.fd, tmp, d.fd, name)
	}
	if err != nil {
		d.remove(tmp)
	}
	return err
}

// rename moves one entry over another inside the directory.
func (d *Dir) rename(from, to string) error {
	if Rename != nil {
		return Rename(d.join(from), d.join(to))
	}
	return syscall.Renameat(d.fd, from, d.fd, to)
}

// remove drops a leftover temporary file.
func (d *Dir) remove(name string) { _ = syscall.Unlinkat(d.fd, name) }

// sync writes the directory itself through to disk.
func (d *Dir) sync() error { return syscall.Fsync(d.fd) }
