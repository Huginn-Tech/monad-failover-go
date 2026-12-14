package promote

import (
	"bytes"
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

// Check before asking the operator to stop the source. Once a swap has
// started the originals may legitimately be gone: use the manifest instead.
func (r *Run) checkOriginalFiles() error {
	for _, name := range []string{"id-secp", "id-bls", "node.toml"} {
		saved := place.FileSHA(filepath.Join(r.backupDir, name))
		if saved == "" || saved != place.FileSHA(filepath.Join(r.p.ConfigDir, name)) {
			return ui.Die("Target identity changed or its backup is unavailable: "+name, "Prepare a fresh plan before stopping the old validator.")
		}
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

// Reopen both keystores on resume. The file checksums alone cannot tell
// whether the password changed between runs.
func (r *Run) checkPassword() error {
	pw := nodeconf.LoadKeystorePassword(r.p.EnvFile)
	defer ui.Zero(pw)
	if len(pw) == 0 || !bytes.Equal(pw, r.tools.Password) {
		return ui.Die("KEYSTORE_PASSWORD changed during preparation. Restore the original password before resuming.")
	}
	if r.opt.Resume && (r.tools.RecoverPubkey(stagedOrLive(r.d.SecpNew, r.p.SecpKey), "secp") != r.secpPub ||
		r.tools.RecoverPubkey(stagedOrLive(r.d.BlsNew, r.p.BlsKey), "bls") != r.blsPub) {
		return ui.Die("Cannot confirm both validator keys with the current KEYSTORE_PASSWORD. Check the password and saved identity before resuming.")
	}
	return nil
}

func (r *Run) recheckPlan() error {
	if r.st.Get("cutover_started") != "1" {
		if err := r.checkOriginalFiles(); err != nil {
			return err
		}
		if err := r.checkUnits(); err != nil {
			return err
		}
	}
	if !r.opt.Resume {
		return nil
	}
	if _, err := record.Inspect(stagedOrLive(r.d.TomlNew, r.p.NodeToml)); err != nil {
		return ui.Die("Cannot validate saved endpoint: " + err.Error())
	}
	if r.ipSource == "detected" {
		if current := netinfo.DetectPublicIPv4(r.p.IPURLs...); current == "" || current != r.ip {
			return ui.Die("Cannot confirm the signed public IP on resume. Check the target address and prepare a fresh plan.")
		}
	}
	body, fetchErr := foundation.Fetch(r.p.FoundationBase, r.network)
	res, note := foundation.Lookup(body, fetchErr, r.network, r.secpPub, r.blsPub, r.p.FoundationMaxAge, r.now())
	if note == foundation.NoteBLSMismatch {
		return ui.Die(note, "Keep both hosts isolated until the validator identity has been verified.")
	}
	if note != "" {
		if r.foundKnown {
			return ui.Die("Cannot revalidate the saved sequence: "+note, "Retry --resume before stopping the source.")
		}
		r.c.Warn("No verified sequence on resume: " + note + ". Check your own records before confirming.")
		return nil
	}
	seq, err := strconv.ParseUint(r.selfSeq, 10, 64)
	if r.foundKnown && res.Seq < r.foundSeq {
		return ui.Die("The snapshot sequence regressed. Verify the latest published record before resuming.")
	}
	if !r.foundKnown || res.Seq > r.foundSeq {
		if err := r.st.Set("snapshot_seq", strconv.FormatUint(res.Seq, 10)); err != nil {
			return err
		}
	}
	if err != nil || seq <= res.Seq {
		return ui.Die("Saved sequence is no longer above the published sequence. If cutover began, follow docs/recovery.md before preparing a new plan.")
	}
	r.snapshotStatus, r.snapshotName, r.foundSeq, r.foundKnown = "found", res.Name, res.Seq, true
	return nil
}
