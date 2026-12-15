package safefile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The files read here belong to another account: a symlink is not followed,
// a FIFO is not waited on, and a file over the limit is not read.
func TestReadTakesOnlyAPlainSmallFile(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("KEY=value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(plain); err != nil || string(got) != "KEY=value\n" {
		t.Fatalf("plain file: %q %v", got, err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(empty); err != nil || len(got) != 0 {
		t.Errorf("empty file: %q %v", got, err)
	}
	if _, err := Read(filepath.Join(dir, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(plain, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link); err == nil || !strings.Contains(err.Error(), link+" is a symbolic link") {
		t.Errorf("symlink: %v", err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(fifo); err == nil || !strings.Contains(err.Error(), fifo+" is not a regular file") {
		t.Errorf("fifo: %v", err)
	}
	if _, err := Read(dir); err == nil {
		t.Error("a directory was read")
	}

	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, Max+1); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(big); err == nil || !strings.Contains(err.Error(), "is larger than") {
		t.Errorf("file over the limit: %v", err)
	}
	// exactly at the limit is still read
	if err := os.Truncate(big, Max); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(big); err != nil || len(got) != Max {
		t.Errorf("file at the limit: %d bytes, %v", len(got), err)
	}
}
