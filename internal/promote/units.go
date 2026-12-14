package promote

import (
	"strings"

	"github.com/s0urledd/monad-failover-go/internal/systemd"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// rpcUnit is the one optional unit. Since Monad 0.17.0 it ships in the
// separate monad-services package and most validators leave it disabled,
// so a node without it is a normal node.
const rpcUnit = "monad-rpc"

// unitCheck is what the units look like before a cutover.
type unitCheck struct {
	problems  []string // each line names the unit and what to do
	unmovable bool     // a unit file under /etc/systemd/system: unitAdvice applies
	rpcAbsent bool     // monad-rpc is not installed
}

// checkUnitFiles reports what would stop the cutover: a required unit
// systemd does not know or that is masked, or a unit file under
// /etc/systemd/system, where `systemctl mask` cannot place its symlink. All
// are found here, before anything is stopped, rather than at cutover with
// the old validator already down.
func checkUnitFiles() (unitCheck, error) {
	var c unitCheck
	for _, u := range systemd.Units {
		path, err := systemd.UnitFile(u)
		if err != nil {
			return c, err
		}
		if path == "" {
			if u == rpcUnit {
				c.rpcAbsent = true
				continue
			}
			c.problems = append(c.problems, u+": not found by systemd")
			continue
		}
		masked, err := systemd.Masked(u)
		if err != nil {
			return c, err
		}
		if masked {
			// A masked RPC is the operator's choice and is left alone.
			if u != rpcUnit {
				c.problems = append(c.problems, u+": masked, and a validator needs it. Run: systemctl unmask "+u)
			}
			continue
		}
		if !systemd.Maskable(path) {
			c.unmovable = true
			c.problems = append(c.problems, u+": unit file is "+path+"; systemctl mask cannot override a unit in /etc/systemd/system")
		}
	}
	return c, nil
}

// lines is the problems followed by the advice that applies to them.
func (c unitCheck) lines() []string {
	out := append([]string{}, c.problems...)
	if c.unmovable {
		out = append(out, unitAdvice...)
	}
	return append(out, "Nothing has been changed.")
}

// found is the one-line result when nothing is wrong.
func (c unitCheck) found() string {
	if c.rpcAbsent {
		return "monad-bft, monad-execution found; unit files can be masked (monad-rpc is not installed and is left out)"
	}
	return "monad-bft, monad-execution, monad-rpc found; unit files can be masked"
}

// unitAdvice is what to do about a unit file the cutover cannot mask.
var unitAdvice = []string{
	"The cutover masks the units so a reboot mid-swap cannot start a half-swapped node.",
	"Move a unit file in /etc/systemd/system to /usr/local/lib/systemd/system/,",
	"run systemctl daemon-reload, and re-run.",
}

func (r *Run) checkUnits() error {
	r.c.Step("SYSTEMD UNITS")
	c, err := checkUnitFiles()
	if err != nil {
		return ui.Die("Cannot query the monad units: "+err.Error(), "Nothing has been changed.")
	}
	if len(c.problems) > 0 {
		return ui.Die("The monad units are not ready; refusing to prepare a cutover.", c.lines()...)
	}
	r.c.OK(c.found())
	return nil
}

// units are the units this run manages: all three, or the two required
// ones when monad-rpc was not installed at the moment the cutover began.
func (r *Run) units() []string {
	if r.st.Get("rpc_absent") != "1" {
		return systemd.Units
	}
	var out []string
	for _, u := range systemd.Units {
		if u != rpcUnit {
			out = append(out, u)
		}
	}
	return out
}

// observeRPC records, before the cutover is marked as begun, whether
// monad-rpc exists and whether it was running, so the run brings back
// exactly what it found. A unit in the middle of a state change says
// neither, and at this point nothing has been touched: stop and say so.
func (r *Run) observeRPC() error {
	path, err := systemd.UnitFile(rpcUnit)
	if err != nil {
		return ui.Die("Cannot query "+rpcUnit+": "+err.Error(), "Nothing has been changed.")
	}
	absent, inactive := "", ""
	if path == "" {
		absent = "1"
	} else {
		state, err := systemd.ActiveState(rpcUnit)
		if err != nil {
			return ui.Die("Cannot query "+rpcUnit+": "+err.Error(), "Nothing has been changed.")
		}
		switch state {
		case "active":
		case "inactive", "failed":
			inactive = "1"
		default:
			return ui.Die(rpcUnit+" is "+state+", neither running nor stopped.",
				"Nothing has been changed. The old validator can be started again as it was.",
				"Check: systemctl status "+rpcUnit,
				"When it has settled: "+r.opt.Argv0+" --resume")
		}
	}
	if err := r.st.Set("rpc_absent", absent); err != nil {
		return err
	}
	return r.st.Set("rpc_inactive", inactive)
}

// rpcLeftStopped reports whether this run will not have monad-rpc running
// after the cutover, and why, for the sync check that depends on it.
func (r *Run) rpcLeftStopped() (bool, string) {
	switch {
	case r.st.Get("rpc_absent") == "1":
		return true, rpcUnit + " is not installed"
	case premasked(r.st.Get("premasked_units"))[rpcUnit]:
		return true, rpcUnit + " was masked before this run"
	case r.st.Get("rpc_inactive") == "1":
		return true, rpcUnit + " was not running before this run and was left stopped"
	}
	return false, ""
}

func unitList(units []string) string { return strings.Join(units, " ") }
