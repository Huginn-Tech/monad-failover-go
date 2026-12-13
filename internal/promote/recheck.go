package promote

import (
	"path/filepath"
	"strconv"

	"github.com/s0urledd/monad-failover-go/internal/foundation"
	"github.com/s0urledd/monad-failover-go/internal/netinfo"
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

func (r *Run) recheckPlan() error {
	if err := r.checkOriginalFiles(); err != nil {
		return err
	}
	if err := r.checkUnits(); err != nil {
		return err
	}
	if !r.opt.Resume {
		return nil
	}
	if _, err := record.Inspect(r.d.TomlNew); err != nil {
		return ui.Die("Cannot validate staged endpoint: " + err.Error())
	}
	if r.ipSource == "detected" {
		if current := netinfo.DetectPublicIPv4(r.p.IPURLs...); current == "" || current != r.ip {
			return ui.Die("Cannot confirm the signed public IP on resume. Check the target address and prepare a fresh plan.")
		}
	}
	body, fetchErr := foundation.Fetch(r.p.FoundationBase, r.network)
	res, note := foundation.Lookup(body, fetchErr, r.network, r.secpPub, r.blsPub, r.p.FoundationMaxAge, r.now())
	if note == foundation.NoteBLSMismatch {
		return ui.Die(note, "Discard the old plan and verify both validator keys.")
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
	if err != nil || seq <= res.Seq {
		return ui.Die("Saved sequence is no longer above the published sequence. Prepare a fresh plan.")
	}
	r.snapshotStatus, r.snapshotName, r.foundSeq, r.foundKnown = "found", res.Name, res.Seq, true
	return nil
}
