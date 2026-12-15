// Package safefile reads the small files of the node that the monad account
// owns: .env and node.toml. This tool reads them as root, and the account
// that owns them could leave a symlink, a FIFO or an endless file under the
// name.
package safefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// Max is the most Read returns. A real .env or node.toml is a few kilobytes.
const Max = 1 << 20

// Read returns the content of the regular file at path. The open follows no
// symlink at the name and does not wait on a FIFO, what was opened must be a
// regular file, and a file over Max bytes is refused. The content is read
// into one buffer that never grows, so a caller that zeroes the result has
// zeroed every copy this function made.
func Read(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s is a symbolic link", path)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// From the open descriptor: a name can change between a look and the open.
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > Max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, Max)
	}
	// One byte more than the size seen: a file that fills it grew meanwhile.
	buf := make([]byte, fi.Size()+1)
	n, err := io.ReadFull(f, buf)
	switch {
	case err == io.EOF || err == io.ErrUnexpectedEOF:
		return buf[:n], nil
	case err != nil:
		clear(buf)
		return nil, err
	}
	clear(buf)
	return nil, fmt.Errorf("%s grew while it was read", path)
}
