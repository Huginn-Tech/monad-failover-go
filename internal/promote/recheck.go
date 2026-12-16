package promote

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/s0urledd/monad-failover-go/internal/foundation"
	"github.com/s0urledd/monad-failover-go/internal/netinfo"
	"github.com/s0urledd/monad-failover-go/internal/nodeconf"
	"github.com/s0urledd/monad-failover-go/internal/place"
	"github.com/s0urledd/monad-failover-go/internal/record"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// begun reports whether a cutover was started, by this run or an earlier
// one. Files on the live node may have been replaced since.
func (r *Run) begun() bool { return r.st.Get("cutover_started") == "1" }

// refuse is a stop that changes nothing itself. Its last line says what that
// means for the node: untouched, or in a cutover only --resume can finish.
func (r *Run) refuse(headline string, lines ...string) error {
	last := "Nothing has been changed. Fix it, then re-run."
	if r.begun() {
		last = "The cutover had already begun; nothing more was changed. Fix it, then run: " + r.opt.Argv0 + " --resume"
	}
	return ui.Die(headline, append(lines, last)...)
}

// begunStop is a stop after the cutover was marked as begun. Whatever the
// cause, the ways out are --resume or a restore by hand, never a fresh run.
func (r *Run) begunStop(headline string, lines ...string) error {
	return ui.Die(headline, append(lines,
		"To finish the cutover, run: "+r.opt.Argv0+" --resume",
		"To roll back instead, and only if the validator never ran on this server,",
		"restore this node's previous identity from: "+r.restoreFrom(),
		"(docs/recovery.md)")...)
}

// freshPlan is what to do when a prepared plan can no longer be used and
// nothing on the node has changed yet. It reads the same whether or not the
// operator has already stopped the old validator.
func (r *Run) freshPlan() []string {
	return []string{
		"Nothing on this node has been changed; the old validator can run again as it was.",
		"For a fresh plan run " + r.opt.Argv0 + " without --resume and answer y to \"Start fresh?\".",
	}
}

// Before replacing any file, require the backed-up original or, on an
// interrupted swap, exactly the content this run may already have placed.
func (r *Run) checkOriginalFiles() error {
	started := r.begun()
	for _, f := range []struct{ name, stagedSHA string }{
		{"id-secp", "staged_secp_sha"},
		{"id-bls", "staged_bls_sha"},
		{"node.toml", "staged_toml_sha"},
	} {
		path := filepath.Join(r.p.ConfigDir, f.name)
		var live string
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
			live = place.FileSHA(path)
		}
		placed := started && live == r.st.Get(f.stagedSHA)
		if live != "" && (placed || live == place.FileSHA(filepath.Join(r.backupDir, f.name))) {
			continue
		}
		if started {
			return ui.Die("Cannot match "+path+" to the backup or the confirmed plan. Refusing to overwrite it.",
				"Do not start services. Compare with "+r.restoreFrom()+" and see docs/recovery.md before resuming.")
		}
		return ui.Die("This node's "+f.name+" changed since it was backed up, or the backup in "+r.backupDir+" is unreadable.",
			r.freshPlan()...)
	}
	return nil
}

// A partial swap may already have moved one or more verified files.
func stagedOrLive(staged, live string) string {
	if _, err := os.Lstat(staged); os.IsNotExist(err) {
		return live
	}
	return staged
}

// checkPassword reopens both keystores. The file checksums alone cannot
// tell whether the password changed between runs, and a node started with
// a password that does not open its keys does not come up.
func (r *Run) checkPassword() error {
	resume := r.opt.Argv0 + " --resume"
	pw := nodeconf.LoadKeystorePassword(r.p.EnvFile)
	defer ui.Zero(pw)
	if len(pw) == 0 || !bytes.Equal(pw, r.tools.Password) {
		return ui.Die("KEYSTORE_PASSWORD in "+r.p.EnvFile+" changed while this run was working.",
			"Restore the value the plan was prepared with, then run: "+resume)
	}
	if !r.opt.Resume {
		return nil
	}
	for _, k := range []struct{ path, kind, want, label string }{
		{stagedOrLive(r.d.SecpNew, r.p.SecpKey), "secp", r.secpPub, "the SECP key"},
		{stagedOrLive(r.d.BlsNew, r.p.BlsKey), "bls", r.blsPub, "the BLS key"},
	} {
		switch got := r.tools.RecoverPubkey(k.path, k.kind); {
		case got == "":
			return ui.Die("monad-keystore could not open "+k.label+" at "+k.path+".",
				"Either KEYSTORE_PASSWORD in "+r.p.EnvFile+" is not the one the plan was prepared with,",
				"or monad-keystore itself is failing. Check both, then run: "+resume)
		case got != k.want:
			return ui.Die(k.label+" at "+k.path+" is not the validator key confirmed in the plan.",
				"Do not start the services. See docs/recovery.md.")
		}
	}
	return nil
}

// recheckPlan looks again at what a prepared plan depends on, while
// refusing it still costs nothing.
//
// Once the cutover has begun the only way is forward, and finishing must
// not depend on a third party being reachable: nothing fetched now could
// change what has to be done, and a half-swapped node that cannot be
// resumed is the worst outcome there is. From that point the recorded
// checksums and the keystore check decide.
func (r *Run) recheckPlan() error {
	if r.begun() {
		r.warnIfSuperseded()
		return nil
	}
	if err := r.checkOriginalFiles(); err != nil {
		return err
	}
	if err := r.checkUnits(); err != nil {
		return err
	}
	if !r.opt.Resume {
		return nil
	}
	if _, err := record.Inspect(stagedOrLive(r.d.TomlNew, r.p.NodeToml)); err != nil {
		return ui.Die(err.Error(), r.freshPlan()...)
	}

	// The record was signed for an address. A different address now means
	// the record is wrong; an unreachable detection service means nothing,
	// and the plan shows the address for the operator to confirm.
	if r.ipSource == "detected" && r.opt.PublicIP != r.ip {
		switch current := netinfo.DetectPublicIPv4(r.p.IPURLs...); {
		case current == "":
			r.c.Warn("Could not re-detect this server's public IP. The record is signed for " + r.ip + "; confirm it in the plan.")
		case current != r.ip:
			r.discardPlan()
			return ui.Die("This server's public IP is now "+current+", but the name record was signed for "+r.ip+".",
				"The plan was discarded. Run "+r.opt.Argv0+" again without --resume.",
				"If detection is wrong, specify --public-ip <target-IPv4> on the new run.")
		}
	}

	body, fetchErr := foundation.Fetch(r.p.FoundationBase, r.network)
	res, note := foundation.Lookup(body, fetchErr, r.network, r.secpPub, r.blsPub, r.p.FoundationMaxAge, r.now())
	switch {
	case note == foundation.NoteBLSMismatch:
		r.discardPlan()
		return r.blsMismatch()
	case note != "":
		// The snapshot is a help, never a dependency: what it said when the
		// plan was prepared stays in the plan.
		r.c.Warn("The Foundation snapshot could not be re-read (" + note + "); the plan shows what it said when prepared.")
		return nil
	}
	seq, err := strconv.ParseUint(r.selfSeq, 10, 64)
	if err != nil || seq <= res.Seq {
		r.discardPlan()
		return ui.Die(fmt.Sprintf("The network now lists sequence %d for this validator; the prepared record carries %s.", res.Seq, r.selfSeq),
			"The superseded plan was discarded. Run "+r.opt.Argv0+" again with a higher sequence.")
	}
	// Only a reading that passed is recorded, and as a whole.
	r.snapshotStatus, r.snapshotName, r.snapshotNote, r.foundSeq, r.foundKnown = "found", res.Name, "", res.Seq, true
	return r.st.SetAll([][2]string{
		{"snapshot_status", r.snapshotStatus},
		{"snapshot_name", r.snapshotName},
		{"snapshot_seq", strconv.FormatUint(res.Seq, 10)},
		{"snapshot_note", ""},
	}...)
}

// warnIfSuperseded tells the operator, on a resume into an unfinished swap,
// when the network already lists a sequence the prepared record does not
// exceed. This node has not run as the validator yet, so such a record came
// from somewhere else. It is a warning above the plan and nothing more: an
// unreachable snapshot says nothing, and the operator decides.
func (r *Run) warnIfSuperseded() {
	if r.st.Get("swap_done") == "1" {
		return // from here on the listed record may be this node's own
	}
	body, fetchErr := foundation.Fetch(r.p.FoundationBase, r.network)
	res, note := foundation.Lookup(body, fetchErr, r.network, r.secpPub, r.blsPub, r.p.FoundationMaxAge, r.now())
	seq, err := strconv.ParseUint(r.selfSeq, 10, 64)
	if note != "" || err != nil || seq > res.Seq {
		return
	}
	r.c.Warn(fmt.Sprintf("The network now lists sequence %d for this validator; the prepared record carries %s.", res.Seq, r.selfSeq))
	r.c.Println("  Peers reject a record that is not higher. If another host published that record,")
	r.c.Println("  answer n below and restore this node from " + r.restoreFrom() + " (docs/recovery.md).")
}

// blsMismatch is the refusal for keys the snapshot contradicts: the SECP
// key is listed with a different BLS key. The plan has been discarded.
func (r *Run) blsMismatch() error {
	return ui.Die("The Foundation snapshot lists this SECP key with a different BLS key.",
		"secp-backup and bls-backup most likely belong to different validators.",
		"The staged keys and the run state were removed; nothing on this node has been changed.",
		"Check both backup files, then run "+r.opt.Argv0+" again.")
}
