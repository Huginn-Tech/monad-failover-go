package promote

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/s0urledd/monad-failover-go/internal/place"
	"github.com/s0urledd/monad-failover-go/internal/systemd"
)

// Peers remember which key last answered from an address and ignore a
// different key there until that memory expires. A node that started minutes
// ago is still remembered under the key it started with, so a validator key
// placed on it right away is not answered, and the node then empties its own
// peer list. On testnet the memory was gone after nine minutes and still
// there after four; settleTime leaves room, it is not a protocol constant.
const settleTime = 15 * time.Minute

// peerCheckAfter is how long after the start the discovery log is judged,
// and peerCheckWindow how far back the tool is willing to read it.
const (
	peerCheckAfter  = 40 * time.Second
	peerCheckWindow = 10 * time.Minute
)

// freshStartLines is the warning for a consensus node that started less than
// settleTime ago, nil otherwise or when the uptime cannot be read.
func freshStartLines() []string {
	up, ok := systemd.ActiveFor("monad-bft")
	if !ok || up >= settleTime {
		return nil
	}
	age := "less than a minute"
	if m := int(up / time.Minute); m == 1 {
		age = "1 minute"
	} else if m > 1 {
		age = fmt.Sprintf("%d minutes", m)
	}
	return []string{
		"monad-bft started " + age + " ago.",
		"  Peers may still tie this address to the key the node started with and",
		"  not answer the validator key. Let it run for 15 minutes before migrating.",
		"  This is a precaution from testnet runs, not a protocol limit.",
	}
}

func (r *Run) peersFile() string { return filepath.Join(r.p.ConfigDir, "peers.toml") }

// backupPeers keeps the peer list the node had when it was stopped. A node
// whose pings go unanswered after the swap writes an empty list over it and
// then has nobody left to ask. Never stops the migration: a missing file is
// normal on a node that keeps its peers elsewhere, and anything else that
// keeps the copy from being made (a symlink or other non-regular file under
// the name, an oversized file, a failed write) is a warning. The services
// are down by now, so the list is read through the config directory's
// descriptor, and the copy is root's at mode 0600 whoever owned the source.
func (r *Run) backupPeers(cfg *place.Dir) {
	src, dst := r.peersFile(), filepath.Join(r.restoreFrom(), "peers.toml")
	if _, err := os.Lstat(dst); err == nil {
		return
	}
	copied, err := cfg.CopyPrivate(filepath.Base(src), dst)
	switch {
	case err != nil:
		r.c.Warn("Could not save the peer list " + src + ": " + err.Error())
	case copied:
		r.c.OK("Peer list saved to " + dst)
	}
}

// peersSilent reports that consensus has been pinging peers since it started
// and not one has answered. It reads the discovery lines monad-bft logs at
// debug level; without them, or outside the window, it reports nothing.
func peersSilent() (pings int, silent bool) {
	up, ok := systemd.ActiveFor("monad-bft")
	if !ok || up < 30*time.Second || up > peerCheckWindow {
		return 0, false
	}
	counts, ok := systemd.JournalCount("monad-bft", up+5*time.Second,
		"sending ping request", "promoting peer to routing info")
	if !ok {
		return 0, false
	}
	return counts[0], counts[0] >= 10 && counts[1] == 0
}

// peersSilentWhy is what the run ends with when the node is up, out of sync
// and unanswered.
func (r *Run) peersSilentWhy(pings int) []string {
	why := []string{
		fmt.Sprintf("Peers are not answering this node: %d discovery pings since the start,", pings),
		"none answered, and the node is not in sync. The validator is NOT participating.",
		"Peers may still tie this address to the key this node ran with before the swap.",
	}
	if saved := filepath.Join(r.restoreFrom(), "peers.toml"); fileExists(saved) {
		why = append(why, "The peer list from before the swap: "+saved)
	}
	return append(why,
		`What to do: docs/recovery.md, "Peers do not answer after the cutover".`,
		"Afterwards: "+r.opt.Argv0+" --resume")
}

func fileExists(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}
