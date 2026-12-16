package monad

import (
	"os"
	"path/filepath"
	"testing"
)

// As root, monad-status runs as the monad account: it executes .env, which
// that account can write. CI runs this with sudo and a monad user.
func TestStatusRunsAsMonadRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir, err := os.MkdirTemp("", "mf-status")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"status: in-sync\"\n" +
		"[ \"$(id -un) $(id -Gn)\" = \"monad monad\" ] && echo \"blockDifference: 1\"\n"
	if err := os.WriteFile(filepath.Join(dir, "monad-status"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "monad-status"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	if status, diff, ok := Status(); !ok || status != "in-sync" || diff != "1" {
		t.Errorf("status %q, difference %q, usable %v", status, diff, ok)
	}
}
