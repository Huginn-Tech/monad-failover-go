package monad

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStatusHasDeadline(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "monad-status")
	os.WriteFile(p, []byte("#!/bin/sh\nexec sleep 5\n"), 0700)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	start := time.Now()
	_, _, ok := StatusWithin(50 * time.Millisecond)
	if ok || time.Since(start) > 2*time.Second {
		t.Fatal("status deadline not enforced")
	}
}

func TestStatusRequiresPlausibleDifference(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	for _, tc := range []struct{ status, diff, want string }{
		{"in-sync", "-50", "in-sync"},
		{"in-sync", "9", "in-sync"},
		{"in-sync", "10", "out-of-sync"},
		{"in-sync", "n/a", "out-of-sync"},
		{"out-of-sync", "-84965953", "out-of-sync"},
		{"in-sync", "-51", ""},
		{"in-sync", "", ""},
		{"in-sync", "invalid", ""},
		{"", "", ""},
	} {
		script := "#!/bin/sh\necho status: " + tc.status + "\necho blockDifference: " + tc.diff + "\n"
		if err := os.WriteFile(filepath.Join(dir, "monad-status"), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		if got, _, ok := Status(); got != tc.want || ok != (tc.want != "") {
			t.Errorf("%+v: got %q, usable=%v", tc, got, ok)
		}
	}
}
