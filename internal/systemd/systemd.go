// Package systemd drives the three Monad units through systemctl.
package systemd

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Units are the services a migration manages, in the order the tool names them.
var Units = []string{"monad-bft", "monad-execution", "monad-rpc"}

// StopTimeout bounds `systemctl stop`, which blocks until every unit has
// exited or hit its own TimeoutStopSec. Execution can take minutes to flush
// on shutdown; the other commands answer in seconds. A variable so the test
// suite can shorten it.
var StopTimeout = 15 * time.Minute

func run(stdout, stderr io.Writer, args ...string) error {
	return runWithin(2*time.Minute, stdout, stderr, args...)
}

func runWithin(limit time.Duration, stdout, stderr io.Writer, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}

// UnitFile returns the path systemd loaded the unit from, "" when the unit
// is not found. A unit whose file lives in /etc/systemd/system cannot be
// masked: mask works by placing a symlink at exactly that path.
func UnitFile(unit string) (string, error) {
	var out bytes.Buffer
	if err := run(&out, io.Discard, "show", "--property=FragmentPath", "--value", unit); err != nil {
		return "", fmt.Errorf("cannot query %s: %w", unit, err)
	}
	return strings.TrimSpace(out.String()), nil
}

// Maskable reports whether mask can take effect for a unit at path.
func Maskable(path string) bool {
	return path != "" && !strings.HasPrefix(path, "/etc/systemd/system/")
}

// IsEnabled returns the first line systemctl prints ("masked", "enabled",
// ...) or "" when the query fails.
func IsEnabled(unit string) string {
	var out bytes.Buffer
	_ = run(&out, io.Discard, "is-enabled", unit)
	line, _, _ := strings.Cut(out.String(), "\n")
	return strings.TrimSpace(line)
}

// IsMasked reports whether the unit is masked.
func IsMasked(unit string) bool { return IsEnabled(unit) == "masked" }

// IsActive reports whether the unit is active.
func IsActive(unit string) bool {
	return run(io.Discard, io.Discard, "is-active", "--quiet", unit) == nil
}

// Mask masks all units; the result is verified by the caller per unit.
func Mask(units ...string) {
	_ = run(io.Discard, io.Discard, append([]string{"mask"}, units...)...)
}

// Unmask unmasks one unit; verified by the caller.
func Unmask(unit string) { _ = run(io.Discard, io.Discard, "unmask", unit) }

// Stop stops all units; the caller checks is-active afterwards.
func Stop(stdout io.Writer, units ...string) error {
	return runWithin(StopTimeout, stdout, io.Discard, append([]string{"stop"}, units...)...)
}

// Enable enables the units. A failure does not keep them from starting, but
// they may then not come back after a reboot, so the caller has to say so.
func Enable(units ...string) error {
	return run(io.Discard, io.Discard, append([]string{"enable"}, units...)...)
}

// Start starts the units, passing systemctl's own output through.
func Start(stdout, stderr io.Writer, units ...string) error {
	return run(stdout, stderr, append([]string{"start"}, units...)...)
}

// ActiveState distinguishes a failed query from a confirmed stopped unit.
func ActiveState(unit string) (string, error) {
	var out bytes.Buffer
	if err := run(&out, io.Discard, "show", "--property=ActiveState", "--value", unit); err != nil {
		return "", fmt.Errorf("cannot query %s: %w", unit, err)
	}
	value := strings.TrimSpace(out.String())
	switch value {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading", "refreshing", "maintenance":
		return value, nil
	}
	return "", fmt.Errorf("unknown active state for %s: %q", unit, value)
}

func Masked(unit string) (bool, error) {
	var out bytes.Buffer
	err := run(&out, io.Discard, "is-enabled", unit)
	value := strings.TrimSpace(out.String())
	// Disabled units legitimately return a nonzero status. Missing output or
	// unknown states cannot establish whether unmasking is safe.
	switch value {
	case "masked":
		return true, nil
	case "enabled", "enabled-runtime", "linked", "linked-runtime", "alias", "static", "indirect", "generated", "transient":
		if err == nil {
			return false, nil
		}
	case "disabled":
		return false, nil
	}
	return false, fmt.Errorf("cannot establish persistent mask state for %s (%q): %v", unit, value, err)
}

// ActiveFor returns how long an active unit has been running since it last
// started. false when that cannot be established: the unit is not active,
// or the answer is not a time this host can be compared with.
func ActiveFor(unit string) (time.Duration, bool) {
	if !IsActive(unit) {
		return 0, false
	}
	var out bytes.Buffer
	if err := run(&out, io.Discard, "show", "--property=ActiveEnterTimestampMonotonic", "--value", unit); err != nil {
		return 0, false
	}
	// microseconds since boot, on the clock /proc/uptime counts in seconds
	started, err := strconv.ParseInt(strings.TrimSpace(out.String()), 10, 64)
	if err != nil || started <= 0 {
		return 0, false
	}
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	first, _, _ := strings.Cut(strings.TrimSpace(string(raw)), " ")
	up, err := strconv.ParseFloat(first, 64)
	if err != nil {
		return 0, false
	}
	d := time.Duration(up*float64(time.Second)) - time.Duration(started)*time.Microsecond
	if d < 0 {
		return 0, false
	}
	return d, true
}

// JournalCount reads the unit's journal for the last `since` and counts the
// lines containing each needle. false when the journal cannot be read in
// time; the counts are then meaningless.
func JournalCount(unit string, since time.Duration, needles ...string) ([]int, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", "-u", unit, "--no-pager", "-q", "-o", "cat",
		fmt.Sprintf("--since=-%ds", int(since/time.Second)))
	cmd.Stderr = io.Discard
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, false
	}
	counts := make([]int, len(needles))
	sc := bufio.NewScanner(pipe)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		for i, n := range needles {
			if bytes.Contains(line, []byte(n)) {
				counts[i]++
			}
		}
	}
	scanErr := sc.Err()
	if scanErr != nil {
		_, _ = io.Copy(io.Discard, pipe)
	}
	if err := cmd.Wait(); err != nil || scanErr != nil {
		return nil, false
	}
	return counts, true
}
