package promote

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/s0urledd/monad-failover-go/internal/monad"
	"github.com/s0urledd/monad-failover-go/internal/netinfo"
	"github.com/s0urledd/monad-failover-go/internal/nodeconf"
	"github.com/s0urledd/monad-failover-go/internal/paths"
	"github.com/s0urledd/monad-failover-go/internal/place"
	"github.com/s0urledd/monad-failover-go/internal/record"
	"github.com/s0urledd/monad-failover-go/internal/rpcports"
	"github.com/s0urledd/monad-failover-go/internal/rpcsync"
	"github.com/s0urledd/monad-failover-go/internal/state"
	"github.com/s0urledd/monad-failover-go/internal/systemd"
	"github.com/s0urledd/monad-failover-go/internal/ui"
	"github.com/s0urledd/monad-failover-go/internal/uptime"
)

func (r *Run) restoreFrom() string {
	if r.backupDir != "" {
		return r.backupDir
	}
	return r.p.BackupRoot
}

// ── phase 7: the plan confirmation, then the swap ───────────────

func withSource(v, source string) string {
	if source == "" {
		return v
	}
	return v + " (" + source + ")"
}

// ipLine is the public IP with where it came from and, for an override,
// what the host itself reported.
func (r *Run) ipLine() string {
	if r.ipSource != "flag" {
		return withSource(r.ip, r.ipSource)
	}
	switch {
	case r.detectedIP == "":
		return r.ip + " (flag; detection failed)"
	case r.detectedIP != r.ip:
		return r.ip + " (flag; host reports " + r.detectedIP + ")"
	}
	return r.ip + " (flag, matches detection)"
}

// snapshotLine says what the Foundation snapshot knows about these keys.
func (r *Run) snapshotLine() string {
	name := ui.Printable(r.snapshotName)
	if name == "" {
		name = "listed"
	}
	switch r.snapshotStatus {
	case "found":
		return fmt.Sprintf("%s, last published seq %d", name, r.foundSeq)
	case "no-record":
		return name + ", no name record published (outside the active set)"
	case "not-listed":
		return "not listed for " + r.network + " (outside the active set?)"
	case "bls-mismatch":
		return name + ", BLS key differs from this validator's entry"
	case "unavailable":
		return "unavailable (" + r.snapshotNote + ")"
	}
	return "not checked"
}

// seqLine is the sequence the record carries. The signer may have emitted
// a higher value than requested; both are shown then.
func (r *Run) seqLine() string {
	if r.selfSeq != "" && r.selfSeq != r.newSeq {
		return r.selfSeq + " (signer emitted; " + r.newSeq + " was " + r.seqSource + ")"
	}
	return withSource(r.newSeq, r.seqSource)
}

// showPlan prints everything the cutover will do, with where each value
// came from, so one look catches a wrong flag or a wrong backup.
func (r *Run) showPlan() {
	host, _ := os.Hostname()
	row := func(k, v string) { r.c.Printf("│  %-12s %s\n", k, v) }
	r.c.Blank()
	r.c.Println("┌─ PLAN ─────────────────────────────────────────────────────")
	row("hostname", ui.Printable(host))
	row("network", r.network)
	if r.syncSkipped {
		row("sync", "not verified, confirmed by operator")
	}
	row("public ip", r.ipLine())
	row("address", r.selfAddress+", auth port "+r.selfAuthPort)
	if l, err := record.Inspect(stagedOrLive(r.d.TomlNew, r.p.NodeToml)); err == nil {
		row("node.toml", l.String())
	}
	row("secp", r.secpPub)
	row("bls", r.blsPub)
	row("snapshot", r.snapshotLine())
	row("seq_num", r.seqLine())
	row("beneficiary", withSource(r.beneficiary, r.benSource))
	row("node_name", withSource(orNone(r.nodeName), r.nameSource))
	r.c.Println("└────────────────────────────────────────────────────────────")

	if nodeconf.ZeroAddressRe.MatchString(r.beneficiary) {
		r.c.Warn("The beneficiary is the ZERO address: this validator will have no beneficiary set.")
	}
	if r.ipSource == "flag" && r.detectedIP != "" && r.detectedIP != r.ip {
		r.c.Warn("--public-ip differs from the address this host reports. Peers must reach this node at " + r.ip + ".")
	}
	if !netinfo.GlobalIPv4(r.ip) {
		r.c.Warn(r.ip + " is not a public address. Peers on the internet cannot reach the node there.")
	}
	if r.opt.PublicIP != "" && r.opt.PublicIP != r.ip {
		r.c.Warn("--public-ip " + r.opt.PublicIP + " is ignored: the name record was already signed for " + r.ip + ".")
	}
	// Only while this node still runs under its own key: after the stop the
	// uptime says nothing about what peers remember.
	if r.st.Get("cutover_started") != "1" {
		if lines := freshStartLines(); lines != nil {
			r.c.Warn(lines[0])
			for _, l := range lines[1:] {
				r.c.Println(l)
			}
		}
	}
	switch r.snapshotStatus {
	case "not-listed":
		r.c.Warn("The Foundation snapshot does not list these keys. Check that the backups belong to this validator.")
	case "bls-mismatch":
		r.c.Warn("The BLS key does not match the snapshot entry for this SECP key. Check that both backups belong to the same validator.")
	}
}

// discardPlan removes what a rejected plan had prepared: the staged files
// and the run state. The live node was never touched; the identity backup
// from phase 3 is kept.
func (r *Run) discardPlan() {
	for _, f := range []string{r.d.SecpNew, r.d.BlsNew, r.d.TomlNew} {
		_ = os.Remove(f)
	}
	r.st.Clear()
}

// confirmPlan is the one confirmation that covers every prepared value,
// including the instruction to stop the old validator before proceeding.
func (r *Run) confirmPlan(restartOnly bool) error {
	r.showPlan()
	r.c.Blank()
	started := r.st.Get("cutover_started") == "1"
	switch {
	case restartOnly:
		r.c.Println("  The validator keys and config are already in place on this host.")
		r.c.Println("  Services may already be running. Check their status before proceeding.")
	case started:
		r.c.Println("  This cutover already began; the plan is what --resume finishes.")
	default:
		r.c.Println("  Nothing on the live node has changed. Answering no removes the staged")
		r.c.Println("  files and the run state, so the next run starts clean.")
	}
	r.c.Blank()
	// `stop` alone does not survive a reboot: the old host would come back
	// as the same validator. `disable --now` stops the units and keeps them
	// from starting at boot.
	r.c.Warn("The old validator must be stopped and must stay stopped, across a reboot too.")
	r.c.Println("  An unreachable host is not proof that it is stopped. On the old validator:")
	r.c.Println("      " + ui.Bold + "systemctl disable --now monad-bft monad-execution" + ui.Reset + "   (and monad-rpc, if it runs there)")
	r.c.Blank()
	prompt := "Confirm this plan and proceed with cutover? (y/N)"
	if restartOnly {
		prompt = "Start the validator services on this host now? (y/N)"
	}
	ans, err := r.c.Ask(prompt)
	if err != nil {
		return err
	}
	ans = strings.ToLower(strings.TrimSpace(ans))
	if ans != "y" && ans != "yes" {
		switch {
		case restartOnly:
			return ui.Die("No further changes made. Services may already be running on this host.",
				"Keep the old validator stopped. Check: systemctl status monad-bft monad-execution",
				"Finish with: "+r.opt.Argv0+" --resume")
		case started:
			return ui.Die("Plan rejected, but the cutover had already begun; nothing more was changed.",
				"Finish it with: "+r.opt.Argv0+" --resume",
				"To roll back instead, restore this node's previous identity from: "+r.restoreFrom(),
				"(see docs/recovery.md)")
		}
		r.discardPlan()
		return ui.Die("Plan rejected — nothing was changed.",
			"The identity backup in "+r.restoreFrom()+" is kept. Re-run with the corrected inputs.")
	}

	r.c.OK("Cutover confirmed")
	return nil
}

func (r *Run) cutover() error {
	r.c.Phase(7, PhasesTotal, "CUTOVER")
	if r.snapshotStatus == "bls-mismatch" && r.st.Get("cutover_started") != "1" {
		r.discardPlan()
		return r.blsMismatch()
	}
	if err := r.recheckPlan(); err != nil {
		return err
	}
	restartOnly := r.st.Get("swap_done") == "1"
	if err := r.confirmPlan(restartOnly); err != nil {
		return err
	}
	if !restartOnly {
		// Every file must still match the checksum recorded when it was
		// prepared and confirmed, or already be in place from an earlier
		// attempt, before any service is touched.
		if err := r.stagedCheck(r.d.SecpNew, r.p.SecpKey, "staged_secp_sha", "the SECP key"); err != nil {
			return err
		}
		if err := r.stagedCheck(r.d.BlsNew, r.p.BlsKey, "staged_bls_sha", "the BLS key"); err != nil {
			return err
		}
		if err := r.stagedCheck(r.d.TomlNew, r.p.NodeToml, "staged_toml_sha", "node.toml"); err != nil {
			return err
		}

		if err := r.checkPassword(); err != nil {
			return err
		}
		if err := r.checkOriginalFiles(); err != nil {
			return err
		}
		// From here on the run mutates the live node: mark it, so a later run
		// without --resume refuses to start fresh over a half-swapped identity.
		// The operator may have sat at the prompt for a while: look once more
		// at everything that can still refuse, while refusing costs nothing.
		if r.st.Get("cutover_started") != "1" {
			if err := r.checkUnits(); err != nil {
				return err
			}
			if err := r.observeRPC(); err != nil {
				return err
			}
			if err := r.checkConfigDir(); err != nil {
				return err
			}
			// The marker below is written through to disk. The staged files
			// must be too, or a power loss after it leaves a begun cutover
			// pointing at files that come back empty.
			if err := r.persistStaged(); err != nil {
				return err
			}
		}
		if err := r.st.Set("cutover_started", "1"); err != nil {
			return err
		}
		if err := r.maskServices(); err != nil {
			return err
		}
		if err := r.stopServices(); err != nil {
			return err
		}
	} else {
		r.c.OK("Files were already swapped by an earlier attempt; bringing services up")
	}

	// The config directory belongs to the monad account, which could move it
	// aside and leave a symlink at its path while the services are down. From
	// here until the start the run reaches it through this descriptor only,
	// never through its path.
	cfg, err := r.openConfigDir(restartOnly)
	if err != nil {
		return err
	}
	defer cfg.Close()

	if !restartOnly {
		r.backupPeers(cfg)

		resume := r.opt.Argv0 + " --resume"
		if err := r.placeOne(cfg, r.d.SecpNew, r.p.SecpKey, "staged_secp_sha", "SECP key"); err != nil {
			if errors.Is(err, place.ErrNotPlaced) {
				return ui.Die("Could not place the SECP key. Services are stopped; nothing has changed.",
					"Fix the cause, then continue with: "+resume)
			}
			return err
		}
		pauseAfterSecp(r)
		if err := r.placeOne(cfg, r.d.BlsNew, r.p.BlsKey, "staged_bls_sha", "BLS key"); err != nil {
			if errors.Is(err, place.ErrNotPlaced) {
				return ui.Die("CRITICAL: the SECP key was placed but the BLS key was not.",
					"This node now has a mismatched identity. Do NOT start the services.",
					"Fix the cause, then continue with: "+resume,
					"(it finishes placing the remaining files). To roll back instead,",
					"restore this node's previous identity from: "+r.restoreFrom())
			}
			return err
		}
		if err := r.placeOne(cfg, r.d.TomlNew, r.p.NodeToml, "staged_toml_sha", "node.toml"); err != nil {
			if errors.Is(err, place.ErrNotPlaced) {
				return ui.Die("CRITICAL: the keys were placed but node.toml was not.",
					"Do NOT start the services with this key/config mismatch.",
					"Fix the cause, then continue with: "+resume,
					"(it finishes placing node.toml). To roll back instead, restore",
					"this node's previous identity from: "+r.restoreFrom())
			}
			return err
		}

		// Stage boundary: the files are in place. Bringing the services back
		// up is a separately resumable step, so an interruption here cannot
		// leave the units masked with nothing left to unmask them.
		if err := r.st.Set("swap_done", "1"); err != nil {
			return err
		}
	}

	// ── 7b: unmask and start (resumable on its own) ──
	if err := r.verifyLiveIdentity(cfg); err != nil {
		return err
	}
	if restartOnly {
		if err := r.checkPassword(); err != nil {
			return err
		}
	}
	// The node opens its files by path. If the path no longer leads to the
	// directory that was written and verified, it would start from elsewhere.
	if !cfg.StillAt() {
		return r.configDirReplaced(restartOnly)
	}
	if err := r.unmaskServices(); err != nil {
		return err
	}
	svcs := r.startableServices()
	if len(svcs) == 0 {
		r.c.Warn("Every monad unit was already masked before this run; not starting any.")
	} else {
		// Masking preserves existing boot links. Never change the RPC boot policy.
		var required []string
		for _, u := range svcs {
			if u != "monad-rpc" {
				required = append(required, u)
			}
		}
		// A failed enable does not stop the start: only the boot link is in
		// doubt, and the operator is told once the units are up.
		var enableErr error
		if len(required) > 0 {
			enableErr = systemd.Enable(required...)
		}
		if err := systemd.Start(r.c.Out, r.c.Err, svcs...); err != nil {
			return ui.Die("The validator keys are in place, but the services failed to start.",
				"The swap is done — do NOT re-run the cutover.",
				"Diagnose: journalctl -xeu monad-bft",
				"Start when fixed: systemctl start "+strings.Join(svcs, " "),
				"Then finish up:  "+r.opt.Argv0+" --resume")
		}
		r.c.OK("Services started")
		if enableErr != nil {
			r.c.Warn("Could not enable " + unitList(required) + ": started now, but they may not start at boot. Run: systemctl enable " + unitList(required))
		}
	}

	// Only now is step 7 complete: files placed AND services up.
	return r.st.Set("last_step", "7")
}

// stagedCheck verifies one staged file against its recorded checksum. Before
// the cutover a refusal leaves the node as it was. Once it has begun, other
// files may already be replaced, and the refusal has to say so.
func (r *Run) stagedCheck(staged, live, key, label string) error {
	err := place.VerifyStagedOrPlaced(staged, live, r.st.Get(key), label)
	if err == nil || r.st.Get("cutover_started") != "1" {
		return err
	}
	// Gone from staging, so the file in place decides, and that one is read
	// through the config directory. If the directory cannot be opened, the
	// path is what has to be repaired: the placed files may be intact behind
	// it, and a rollback is not the way forward.
	if _, statErr := os.Lstat(staged); statErr != nil {
		dir := filepath.Dir(live)
		d, openErr := place.OpenDir(dir)
		if openErr != nil {
			return ui.Die("Cannot open the config directory "+dir+" safely: "+openErr.Error()+".",
				"This cutover had already begun. Check that the services are stopped and masked, and keep them so.",
				"The run follows no symbolic link on the way there. Make every part of that path a",
				"real directory again (docs/recovery.md), then continue with: "+r.opt.Argv0+" --resume")
		}
		_ = d.Close()
	}
	return ui.Die(label+" is neither intact in staging nor in place with the confirmed content.",
		"This cutover had already begun: files on the live node may have been replaced.",
		"Check that the services are stopped and masked. Do NOT start them.",
		"Restore this node's previous identity from: "+r.restoreFrom(),
		"(docs/recovery.md), then start a fresh run.")
}

// persistStaged writes the three staged files and their directory through to
// disk. The keystores are written by monad-keystore, which does not do so.
func (r *Run) persistStaged() error {
	fail := func(what string, err error) error {
		return ui.Die("Could not write "+what+" through to disk: "+err.Error(),
			"Nothing has been changed. Check the disk, then run: "+r.opt.Argv0+" --resume")
	}
	for _, path := range []string{r.d.SecpNew, r.d.BlsNew, r.d.TomlNew} {
		f, err := os.Open(path)
		if err != nil {
			return fail(path, err)
		}
		err = f.Sync()
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fail(path, err)
		}
	}
	if err := place.SyncDir(r.d.Staging); err != nil {
		return fail(r.d.Staging, err)
	}
	return nil
}

// configDirFinding is the refusal for a config path the cutover could not
// open: it follows no symlink on the way there. nil when it can. The live
// run and the dry run share it. MONAD_HOME can only name another path to
// the home directory; what lies below it has no setting of its own.
func configDirFinding(p paths.Paths) []string {
	d, err := place.OpenDir(p.ConfigDir)
	if err == nil {
		_ = d.Close()
		return nil
	}
	headline := "Cannot use the config directory " + p.ConfigDir + ": " + err.Error() + "."
	if errors.Is(err, os.ErrNotExist) {
		// Not there at all: nothing about links to explain.
		return []string{headline}
	}
	return []string{
		headline,
		"The cutover writes there as root and follows no symbolic link on the way, so the",
		"path must contain none. If the link is " + p.MonadHome + " or above it, set MONAD_HOME",
		"to the real path (readlink -f shows it). If it is below, replace the link with the",
		"real directory.",
	}
}

// checkConfigDir refuses such a path while nothing has changed.
func (r *Run) checkConfigDir() error {
	f := configDirFinding(r.p)
	if f == nil {
		return nil
	}
	return ui.Die(f[0], append(f[1:], "Nothing has been changed. Fix the path, then run "+r.opt.Argv0+" again.")...)
}

// openConfigDir opens the config directory for the swap and the checks
// before the start. A failure here comes after the stop, so it says what
// state the node is left in.
func (r *Run) openConfigDir(swapped bool) (*place.Dir, error) {
	d, err := place.OpenDir(r.p.ConfigDir)
	if err == nil {
		return d, nil
	}
	left := "The services are stopped and masked; this attempt has placed no file."
	if swapped {
		left = "The keys and config were placed by an earlier attempt; nothing was unmasked or started now."
	}
	return nil, ui.Die("Cannot open the config directory "+r.p.ConfigDir+": "+err.Error()+".",
		left,
		"The run follows no symbolic link on the way there. Do NOT start the services.",
		"Inspect the directory and see docs/recovery.md, then continue with: "+r.opt.Argv0+" --resume")
}

// configDirReplaced is the refusal when the config path stopped leading to
// the directory the run wrote to and verified.
func (r *Run) configDirReplaced(swapped bool) error {
	msg := "The config directory " + r.p.ConfigDir + " was replaced while the services were stopped."
	left := "The services stay stopped and masked. Do NOT start them."
	if swapped {
		msg = "The config directory " + r.p.ConfigDir + " was replaced while this run was verifying it."
		left = "Nothing was unmasked or started by this run. Do NOT start the services."
	}
	return ui.Die(msg,
		"The validator files are in the directory that was there before. The path",
		"now leads somewhere else, and the node would start from there.",
		left,
		"Inspect the directory and see docs/recovery.md, then continue with: "+r.opt.Argv0+" --resume")
}

func (r *Run) placeOne(cfg *place.Dir, staged, live, key, label string) error {
	uid, gid, err := r.placementOwner()
	if err != nil {
		return err
	}
	already, err := place.VerifiedOwned(staged, cfg, filepath.Base(live), r.st.Get(key), label, r.restoreFrom(), uid, gid)
	if err != nil {
		return err
	}
	if already {
		r.c.OK(label + " already in place from a previous cutover attempt")
	} else {
		r.c.OK(label + " placed")
	}
	return nil
}

func premasked(pre string) map[string]bool {
	m := map[string]bool{}
	for _, u := range strings.Fields(pre) {
		m[u] = true
	}
	return m
}

// maskServices masks the units before the swap. A reboot between the three
// file swaps would otherwise let systemd start the units with a half-swapped
// identity: stopping a unit does not stop it coming back on boot. Masking
// does, and it survives a reboot (a --runtime mask does not). Units already
// masked before this run are recorded so they are not unmasked afterwards.
func (r *Run) maskServices() error {
	r.c.Step("MASK MONAD SERVICES")
	// Record what the operator had already masked BEFORE masking anything.
	// If the observation were written after the first mask, an interruption
	// in between would leave a resume reading this run's own masks as the
	// operator's, and it would then refuse to unmask them.
	if r.st.Get("mask_observed") != "1" {
		var pre []string
		for _, u := range r.units() {
			masked, err := systemd.Masked(u)
			if err != nil {
				return err
			}
			if masked {
				pre = append(pre, u)
			}
		}
		if err := r.st.Set("premasked_units", strings.Join(pre, " ")); err != nil {
			return err
		}
		if err := r.st.Set("mask_observed", "1"); err != nil {
			return err
		}
	}
	systemd.Mask(r.units()...)
	for _, u := range r.units() {
		masked, err := systemd.Masked(u)
		if err != nil {
			return err
		}
		if !masked {
			return ui.Die("Could not mask "+u+" — refusing to start the swap.",
				"Without a mask, a reboot mid-swap would start this node with a",
				"half-swapped identity. Nothing has been changed.",
				"Check: systemctl mask "+unitList(r.units()))
		}
	}
	if err := r.st.Set("services_masked", "1"); err != nil {
		return err
	}
	r.c.OK("Services masked for the swap")
	return nil
}

func (r *Run) stopServices() error {
	r.c.Step("STOP MONAD SERVICES")
	if err := systemd.Stop(r.c.Out, r.units()...); err != nil {
		return ui.Die("Could not stop all services; refusing to swap files.", "Check systemd, then continue with: "+r.opt.Argv0+" --resume")
	}
	r.sleep(time.Second)
	still := false
	for _, u := range r.units() {
		active, err := systemd.ActiveState(u)
		if err != nil {
			return err
		}
		if active != "inactive" && active != "failed" {
			still = true
			r.c.Warn(u + " still running")
		}
	}
	if still {
		return ui.Die("Could not stop all services")
	}
	r.c.OK("Services stopped")
	return nil
}

// unmaskServices unmasks only what this run masked; a unit the operator had
// masked beforehand stays masked.
func (r *Run) unmaskServices() error {
	pre := premasked(r.st.Get("premasked_units"))
	var failed []string
	for _, u := range r.units() {
		if pre[u] {
			continue
		}
		systemd.Unmask(u)
		masked, err := systemd.Masked(u)
		if err != nil {
			return err
		}
		if masked {
			failed = append(failed, u)
		}
	}
	if len(failed) > 0 {
		return ui.Die("Could not unmask: "+strings.Join(failed, " "),
			"The keys and config are in place but these units cannot start while",
			"masked. Unmask them, then finish with: "+r.opt.Argv0+" --resume")
	}
	return r.st.Set("services_masked", "0")
}

// verifyLiveIdentity: the swap may have happened in an earlier run, possibly
// long ago. Nothing is started until all three live files still match what
// was placed.
func (r *Run) verifyLiveIdentity(cfg *place.Dir) error {
	r.c.Step("VERIFY PLACED IDENTITY")
	if err := place.CheckLive(cfg, filepath.Base(r.p.SecpKey), r.st.Get("staged_secp_sha"), "the SECP key", r.restoreFrom()); err != nil {
		return err
	}
	if err := place.CheckLive(cfg, filepath.Base(r.p.BlsKey), r.st.Get("staged_bls_sha"), "the BLS key", r.restoreFrom()); err != nil {
		return err
	}
	if err := place.CheckLive(cfg, filepath.Base(r.p.NodeToml), r.st.Get("staged_toml_sha"), "node.toml", r.restoreFrom()); err != nil {
		return err
	}
	uid, gid, err := r.placementOwner()
	if err != nil {
		return err
	}
	for _, p := range []string{r.p.SecpKey, r.p.BlsKey, r.p.NodeToml} {
		if err := cfg.CheckMetadata(filepath.Base(p), uid, gid); err != nil {
			return err
		}
	}
	r.c.OK("Live identity matches what was placed")
	return nil
}

// Recheck keys on every verification retry, even after export. The operator
// may have edited node.toml since starting the validator.
func (r *Run) checkMigratedKeys() error {
	keys := []struct{ path, want, label string }{
		{r.p.SecpKey, r.st.Get("staged_secp_sha"), "The SECP key"},
		{r.p.BlsKey, r.st.Get("staged_bls_sha"), "The BLS key"},
	}
	refuse := func(label, path string) error {
		return ui.Die(label+" at "+path+" is not the file this migration placed; no backup of it is exported.",
			"The validator services are running on this host. Do not restore the full-node",
			"backup and do not start the old validator.",
			"Compare the key's public key with the plan in the run log under "+r.p.LogDir+",",
			"put the migrated key back if it was replaced, then run: "+r.opt.Argv0+" --resume")
	}
	// Read through the directory descriptor: a symlink on the way to a key,
	// or at the key itself, is not the file this migration placed.
	cfg, err := place.OpenDir(r.p.ConfigDir)
	if err != nil {
		return refuse(keys[0].label, keys[0].path)
	}
	defer cfg.Close()
	for _, k := range keys {
		if !state.Sha64(k.want) || cfg.SHA(filepath.Base(k.path)) != k.want {
			return refuse(k.label, k.path)
		}
	}
	return nil
}

// startableServices leaves out units the operator had masked before this
// run, so they are not started either.
func (r *Run) startableServices() []string {
	pre := premasked(r.st.Get("premasked_units"))
	var out []string
	for _, u := range r.units() {
		if u == "monad-rpc" && r.st.Get("rpc_inactive") == "1" {
			continue
		}
		if !pre[u] {
			out = append(out, u)
		}
	}
	return out
}

// ── phase 8: verify, uptime, fresh backups ───────────────────────────

func (r *Run) verify() error {
	r.c.Phase(8, PhasesTotal, "VERIFY")
	if err := r.postVerify(); err != nil {
		return err
	}
	if err := r.checkMigratedKeys(); err != nil {
		return err
	}
	r.checkUptimeAPI()
	// A pending sync retries verification, not an already completed export.
	if r.st.Get("backups_exported") != "1" {
		if err := r.refreshKeyBackups(); err != nil {
			if errors.Is(err, monad.ErrBackupNotVerified) {
				return ui.Die("The export did not produce a backup of the migrated key.",
					"The validator services are running on this host; nothing about them was changed.",
					"What monad-keystore wrote was discarded. Until the export completes, do not rely on",
					"secp-backup / bls-backup in "+r.p.BackupRoot+"; previous copies are preserved there as *.bak.",
					"Check monad-keystore, then retry with: "+r.opt.Argv0+" --resume")
			}
			return ui.Die("Key backup export failed after cutover.",
				"Check sync and participation independently. Previous backup",
				"copies are preserved as *.bak in "+r.p.BackupRoot+".",
				"Retry verification and export with: "+r.opt.Argv0+" --resume")
		}
		r.refreshPubkeyList()
		if err := r.st.Set("backups_exported", "1"); err != nil {
			return err
		}
	}
	if !r.verifyPending {
		return r.st.Set("last_step", "8")
	}
	return nil
}

// postVerify is the hard health gate after cutover: `systemctl start`
// returning success does not mean the services survived their first
// seconds. Wait, then require consensus and execution to be active. RPC may
// be deliberately masked by the operator; that choice is preserved without
// treating a stopped validator as healthy.
func (r *Run) postVerify() error {
	r.c.Step("POST-CUTOVER VERIFICATION")
	r.sleep(r.p.HealthWait)
	pre := premasked(r.st.Get("premasked_units"))
	resume := r.opt.Argv0 + " --resume"
	for _, u := range r.units() {
		if u == "monad-rpc" && pre[u] {
			r.c.Println("  monad-rpc was masked before this run; left unchanged.")
			continue
		}
		if u == "monad-rpc" && r.st.Get("rpc_inactive") == "1" {
			r.c.Println("  monad-rpc was inactive before migration. Startup is managed by the operator.")
			continue
		}
		if pre[u] && !systemd.IsActive(u) {
			return ui.Die(u+" was already masked, but is required for validation.",
				"It has not been unmasked automatically. After checking why it was masked:",
				"  systemctl unmask "+u+" && systemctl start "+u,
				"Then finish: "+resume)
		}
		if !systemd.IsActive(u) {
			return ui.Die(u+" is not active after cutover.",
				"Check:  journalctl -xeu "+u,
				"Start:  systemctl start "+u,
				"Finish: "+resume)
		}
	}
	r.c.OK("All required services active")

	// Active units and a synced, participating node are two different
	// results. Give sync a bounded window instead of judging it five seconds
	// in, and if it still has not caught up, say so rather than declaring
	// success.
	r.verifyPending = false
	r.syncSkipped = false
	haveStatus := monad.Have("monad-status")
	var rpcCfg rpcsync.Config
	limit := r.p.SyncWait
	began := time.Now()
	deadline := began.Add(limit)
	var status string
	peersChecked := false
	// unanswered ends the wait early: a node no peer answers does not catch
	// up by waiting, and the operator needs to know now.
	unanswered := func() bool {
		peersChecked = true
		pings, silent := peersSilent()
		if !silent {
			return false
		}
		r.verifyPending = true
		r.pendingWhy = r.peersSilentWhy(pings)
		r.c.Warn("Peers are not answering this node.")
		return true
	}
	lastNote := began
	for {
		timeout := 30 * time.Second
		if limit > 0 && time.Until(deadline) < timeout {
			timeout = time.Until(deadline)
		}
		if timeout <= 0 {
			break
		}
		if haveStatus {
			reading, _, ok := monad.StatusWithin(timeout)
			if !ok {
				r.c.Warn(statusFallback)
				haveStatus = false
			} else if reading == "in-sync" {
				r.c.OK("Node is in-sync")
				return nil
			} else {
				status = reading
			}
		}
		if !haveStatus {
			if rpcCfg.Local == "" {
				cfg, err := rpcSyncConfig(r.p, r.network)
				if err != nil {
					r.verifyPending = true
					r.c.Warn("Sync could not be confirmed: " + err.Error())
					return nil
				}
				rpcCfg = cfg
			}
			res := rpcsync.Verify(rpcCfg)
			if res.Verdict == rpcsync.InSync {
				r.c.OK("Node is in-sync")
				return nil
			}
			// Never turn a failed sync reading into an approval on a later poll.
			if status == "" && noSyncSource(res) {
				if r.st.Get("sync_skipped") == "1" {
					r.syncSkipped = true
					return nil
				}
				r.verifyPending = true
				r.pendingWhy = []string{noSyncMessage, "Start monad-rpc or install monad-status, then run: " + resume}
				return nil
			}
			status = res.Detail
		}
		if limit <= 0 || !time.Now().Before(deadline) {
			break
		}
		if !peersChecked && time.Since(began) >= peerCheckAfter && unanswered() {
			return nil
		}
		if time.Since(lastNote) >= 15*time.Second {
			lastNote = time.Now()
			r.c.Printf("  Waiting for sync, %ds of %ds: %s\n", int(time.Since(began)/time.Second), int(limit/time.Second), status)
		}
		pause := 5 * time.Second
		if remaining := time.Until(deadline); remaining < pause {
			pause = remaining
		}
		if pause > 0 {
			r.sleep(pause)
		}
	}
	if !peersChecked && unanswered() {
		return nil
	}
	r.verifyPending = true
	if status == "" {
		status = "no status"
	}
	if haveStatus {
		r.c.Warn(fmt.Sprintf("Node reports %s after %ds — not in-sync yet.", status, int(limit/time.Second)))
	} else {
		r.c.Warn(fmt.Sprintf("Sync not confirmed via RPC after %ds: %s.", int(limit/time.Second), status))
	}
	return nil
}

// checkUptimeAPI asks the network how it sees this validator. It never
// blocks the flow.
func (r *Run) checkUptimeAPI() {
	r.c.Step("VALIDATOR UPTIME CHECK")
	base := r.p.UptimeTestnet
	if r.network == "mainnet" {
		base = r.p.UptimeMainnet
	}
	url := uptime.URL(base, r.secpPub)
	rep, ok := uptime.Fetch(url)
	if !ok {
		r.c.Warn("Validator not visible in the uptime API yet (this can take a few minutes).")
		r.c.Println("  Check later: " + url)
		return
	}
	name := rep.Name
	if name == "" {
		name = "validator"
	}
	if rep.Status == "active" {
		r.c.OK(name + " is " + ui.Bold + rep.Status + ui.Reset + " on " + r.network + " (uptime API)")
	} else {
		status := rep.Status
		if status == "" {
			status = "unknown"
		}
		r.c.Warn(name + " is " + status + " on " + r.network + " (uptime API).")
		r.c.Println("  Check later: " + url)
	}
	or := func(s string) string {
		if s == "" {
			return "?"
		}
		return s
	}
	r.c.Printf("  Uptime (24h): %s%% (%s finalized, %s timeout)\n", or(rep.UptimePercent), or(rep.Finalized), or(rep.Timeout))
	if rep.LastRound != "" {
		r.c.Println("  Last round:   " + rep.LastRound)
	}
}

// refreshKeyBackups re-exports official-format key backups from the live
// validator keys. It returns an error so the caller keeps the resume state;
// otherwise the printed --resume advice would find nothing to resume.
func (r *Run) refreshKeyBackups() error {
	r.c.Step("REFRESH KEY BACKUPS")
	if err := place.PrivateDir(r.p.BackupRoot); err != nil {
		return err
	}
	_ = os.Chmod(r.p.BackupRoot, 0o700)
	// A run killed during an export leaves its temporary file behind, and
	// that file holds the IKM in plaintext under a name nobody looks for.
	if entries, err := os.ReadDir(r.p.BackupRoot); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), ".key-backup-") {
				_ = os.Remove(filepath.Join(r.p.BackupRoot, e.Name()))
			}
		}
	}
	ts := r.now().Format("20060102150405")
	se := filepath.Join(r.p.BackupRoot, "secp-backup")
	bl := filepath.Join(r.p.BackupRoot, "bls-backup")
	for _, f := range []string{se, bl} {
		if _, err := os.Lstat(f); err == nil {
			reserved, err := os.CreateTemp(r.p.BackupRoot, filepath.Base(f)+"."+ts+"-*.bak")
			if err != nil {
				return err
			}
			name := reserved.Name()
			if err := reserved.Close(); err != nil {
				os.Remove(name)
				return err
			}
			if err := os.Rename(f, name); err != nil {
				os.Remove(name)
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	// Each export is read back against the key the plan confirmed before it
	// takes its final name.
	err := r.tools.ExportBackup(r.p.SecpKey, "secp", se, r.secpPub)
	if err == nil {
		err = r.tools.ExportBackup(r.p.BlsKey, "bls", bl, r.blsPub)
	}
	if err != nil {
		r.c.Warn("Could not re-export key backups.")
		r.c.Println("  Previous copies are preserved as *.bak in " + r.p.BackupRoot + ".")
		return err
	}
	r.c.OK("Key backups exported: " + r.p.BackupRoot + "/{secp-backup,bls-backup}")
	r.c.Warn("Store copies of both files OUTSIDE this server (password manager / vault).")
	r.c.Println("  These files contain unencrypted secret keys. Anyone holding them can use this identity.")
	return nil
}

// refreshPubkeyList rewrites the public-key listing the install guide keeps
// at /home/monad/pubkey-secp-bls with the "public key" lines of the fresh
// exports, in the guide's grep format. The node does not read it; a stale
// copy only misleads whoever does. Best effort: a failure is a warning.
func (r *Run) refreshPubkeyList() {
	fail := func(why string) { r.c.Warn("pubkey-secp-bls not refreshed: " + why) }
	var lines []string
	for _, f := range []string{filepath.Join(r.p.BackupRoot, "secp-backup"), filepath.Join(r.p.BackupRoot, "bls-backup")} {
		data, err := os.ReadFile(f)
		if err != nil {
			fail(err.Error())
			return
		}
		// The file also holds the secret. It stays in this one buffer, which
		// is zeroed below; only a public-key line is ever made a string.
		for _, l := range bytes.Split(data, []byte("\n")) {
			if monad.ContainsFold(l, []byte("public key")) {
				lines = append(lines, f+":"+string(bytes.TrimRight(l, "\r")))
			}
		}
		ui.Zero(data)
	}
	if len(lines) != 2 {
		fail("public key lines not found in the exports")
		return
	}
	uid, gid, err := r.placementOwner()
	if err != nil {
		fail(err.Error())
		return
	}
	// The home directory belongs to the monad account. The listing is written
	// through a descriptor of it, as the config files are, and never by path.
	// The rename replaces whatever has the name, a symlink included, without
	// following it.
	home, err := place.OpenDir(filepath.Dir(r.p.PubkeyList))
	if err != nil {
		fail(err.Error())
		return
	}
	defer home.Close()
	if err := home.WriteFile(filepath.Base(r.p.PubkeyList), []byte(strings.Join(lines, "\n")+"\n"), 0o644, uid, gid); err != nil {
		fail(err.Error())
		return
	}
	r.c.OK("Public key listing refreshed: " + r.p.PubkeyList)
}

// ── done ─────────────────────────────────────────────────────────────

// ErrVerificationPending distinguishes a completed swap from confirmed sync.
var ErrVerificationPending = errors.New("sync verification pending")

func (r *Run) finish() error {
	for _, f := range []string{r.d.SecpNew, r.d.BlsNew, r.d.TomlNew} {
		_ = os.Remove(f)
	}

	// The swap succeeded either way; only sync is unconfirmed. Keep the
	// resume state so a later run re-checks, and do not print an
	// unconditional success.
	if r.verifyPending {
		r.c.Blank()
		r.c.Warn(ui.Bold + "CUTOVER COMPLETE — VERIFICATION PENDING" + ui.Reset)
		r.c.Println("  The validator keys and config are in place and the services are")
		if len(r.pendingWhy) > 0 {
			r.c.Println("  running.")
			for _, l := range r.pendingWhy {
				r.c.Println("  " + l)
			}
			r.c.Blank()
			return ErrVerificationPending
		}
		r.c.Println("  running. The node has not reported in-sync yet, which is normal for")
		r.c.Println("  a short while after a migration.")
		r.c.Blank()
		r.c.Println("  Re-check sync before closing the migration:  " + ui.Bold + r.opt.Argv0 + " --resume" + ui.Reset)
		r.c.Blank()
		return ErrVerificationPending
	}

	r.st.Clear()
	r.c.Blank()
	r.c.Println(ui.Green + "════════════════════════════════════════════════════════════" + ui.Reset)
	r.c.Println("   " + ui.Green + "✔" + ui.Reset + "  " + ui.Bold + "VALIDATOR PROMOTION COMPLETE" + ui.Reset)
	r.c.Println(ui.Green + "════════════════════════════════════════════════════════════" + ui.Reset)

	r.c.Blank()
	if r.syncSkipped {
		r.c.Warn("Sync verification skipped by operator. Verify sync and consensus participation independently.")
	} else {
		r.c.Println("  Services and sync verified. Confirm consensus participation independently.")
	}
	r.c.Println(ui.Bold + "NODE STATUS" + ui.Reset)
	r.c.Println("journalctl -fu monad-bft")

	r.c.Blank()
	r.c.Println(ui.Bold + "VALIDATOR EVENTS" + ui.Reset)
	r.c.Println(`journalctl -u monad-ledger-tail -o cat -f | grep -i "` + r.secpPub + `"`)

	r.c.Blank()
	r.c.Warn("If you have downstream full nodes, update this validator's")
	r.c.Println("  name record in their node.toml to maintain connectivity.")

	r.rpcClosingNote()

	r.c.Blank()
	r.c.Warn("VDP: validators are required to push metrics to Monad Foundation's")
	r.c.Println("  monitoring infrastructure. Make sure this server is pushing them:")
	r.c.Println("  https://docs.monad.xyz/node-ops/validator-delegation-program")
	r.c.Blank()
	return nil
}

// rpcClosingNote is raised after the promotion, alongside the other things
// the operator now has to go and do. By this point the machine is a
// validator, which is when an exposed RPC port actually matters.
func (r *Run) rpcClosingNote() {
	r.c.Blank()
	r.c.Warn("Block public access to RPC and metrics ports (8080, 8081, 9143, etc.).")
	r.c.Println("  Allow trusted sources only.")
}

// portsText renders the checked port list for messages.
func portsText() string {
	parts := make([]string, len(rpcports.Ports))
	for i, p := range rpcports.Ports {
		parts[i] = fmt.Sprint(p)
	}
	return strings.Join(parts, " ")
}
