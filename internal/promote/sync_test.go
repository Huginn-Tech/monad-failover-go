package promote

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/s0urledd/monad-failover-go/internal/testutil"
)

const syncPrompt = "Continue without the sync check?"

func closedRPC() string {
	s := httptest.NewServer(nil)
	s.Close()
	return s.URL
}

func TestSyncConsentOnlyOnce(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	h.withoutMonadStatus()
	h.p.RPCLocal = closedRPC()
	t.Setenv("MOCK_RPC_DISABLED", "inactive")
	code, out := h.dryRun(h.keys)
	if code != 0 || h.stateExists() {
		t.Fatalf("dry run exit %d:\n%s", code, out)
	}
	expect(t, strings.ToLower(out), "cannot verify")
	reject(t, out, syncPrompt)

	for _, input := range []string{"n\n", "\n", ""} {
		code, out = h.run(input, h.normalOpts())
		if code != 1 || h.stateValue("sync_skipped") != "" {
			t.Fatalf("input %q exit %d:\n%s", input, code, out)
		}
		expect(t, out, syncPrompt+" (y/N)")
		h.assertServicesUntouched()
	}

	code, out = h.run("y\n"+interruptAtPlan(beneficiary, nodeName, "8"), h.normalOpts())
	if code != 1 || h.stateValue("sync_skipped") != "1" || h.stateValue("last_step") != "6" {
		t.Fatal(out)
	}
	expect(t, out, syncPrompt, "not verified, confirmed by operator")

	code, out = h.run(resumeStdin, Options{Resume: true})
	if code != 0 || h.stateExists() {
		t.Fatalf("resume exit %d:\n%s", code, out)
	}
	expect(t, out, "not verified, confirmed by operator", "Sync verification skipped by operator", "Key backups exported")
	reject(t, out, syncPrompt, "Services and sync verified")
}

func TestAvailableSourceOverridesSyncConsent(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	withStatus := os.Getenv("PATH")
	h.withoutMonadStatus()
	h.p.RPCLocal = closedRPC()
	t.Setenv("MOCK_MISSING_UNIT", "monad-rpc")
	code, out := h.run("y\n"+interruptAtPlan(beneficiary, nodeName, "8"), h.normalOpts())
	if code != 1 || h.stateValue("sync_skipped") != "1" {
		t.Fatal(out)
	}
	h.p.RPCLocal = h.ep.RPCLocalURL()
	h.ep.Local.Chain = testutil.MainnetChain
	code, out = h.run(resumeStdin, Options{Resume: true})
	if code != 1 {
		t.Fatal(out)
	}
	expect(t, out, "local RPC is on chain")
	reject(t, out, syncPrompt)
	h.assertServicesUntouched()

	// Once installed, monad-status supplies both preflight and final checks.
	t.Setenv("PATH", withStatus)
	code, out = h.run(resumeStdin, Options{Resume: true})
	if code != 0 || h.stateExists() {
		t.Fatal(out)
	}
	expect(t, out, "Node is in-sync")
	reject(t, out, syncPrompt, "not verified, confirmed by operator", "Sync verification skipped")
}

func TestActiveRPCWithoutListenerCannotBeSkipped(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	h.withoutMonadStatus()
	h.p.RPCLocal = closedRPC()
	code, out := h.run("y\n", h.normalOpts())
	if code != 1 {
		t.Fatal(out)
	}
	reject(t, out, syncPrompt)
	h.assertServicesUntouched()
}

func TestPendingSyncRechecksLocalRPC(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	h.withoutMonadStatus()
	t.Setenv("MOCK_RPC_DISABLED", "inactive")
	h.ep.Local.DownAfter = 4 // RPC stops answering after preflight.
	code, out := h.normalRun()
	if code != 2 {
		t.Fatal(out)
	}
	h.p.RPCLocal = closedRPC()
	code, out = h.run("", Options{Resume: true})
	if code != 2 {
		t.Fatal(out)
	}
	reject(t, out, syncPrompt)
	t.Setenv("MOCK_RPC_DISABLED", "active")
	h.p.RPCLocal = h.ep.RPCLocalURL()
	h.ep.Local.DownAfter = 0
	code, out = h.run("", Options{Resume: true})
	if code != 0 || h.stateExists() {
		t.Fatal(out)
	}
	expect(t, out, "Node is in-sync")
	reject(t, out, syncPrompt, "Sync verification skipped")
}

func TestApprovedSkipDoesNotHideStartingRPC(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	h.withoutMonadStatus()
	h.p.RPCLocal = closedRPC()
	t.Setenv("MOCK_RPC_DISABLED", "inactive")
	t.Setenv("MOCK_STOP_FAIL", "1")
	if code, out := h.run("y\n"+normalStdin(beneficiary, nodeName, "8"), h.normalOpts()); code != 1 || h.stateValue("cutover_started") != "1" {
		t.Fatal(out)
	}
	os.Unsetenv("MOCK_STOP_FAIL")
	os.Unsetenv("MOCK_RPC_DISABLED")
	// After services restart the unit is active, but the local port is still closed.
	code, out := h.run(resumeStdin, Options{Resume: true})
	if code != 2 || !h.stateExists() {
		t.Fatal(out)
	}
	expect(t, out, "VERIFICATION PENDING")
	reject(t, out, syncPrompt, "Sync verification skipped by operator")
}

func TestStatusFailureUsesRPC(t *testing.T) {
	for _, cause := range []string{"exit", "invalid difference"} {
		t.Run(cause, func(t *testing.T) {
			h := newHarness(t)
			h.healthyEnv()
			if cause == "exit" {
				t.Setenv("MOCK_STATUS_EXIT", "1")
			} else {
				t.Setenv("MOCK_BLOCK_DIFF", "-84965953")
			}
			h.ep.Local.Head = 10
			if code, out := h.dryRun(h.keys); code != 1 || !strings.Contains(out, "node is not in sync") {
				t.Fatal(out)
			}
			code, out := h.normalRun()
			if code != 1 {
				t.Fatal(out)
			}
			expect(t, out, statusFallback, "Node is not in sync")
			reject(t, out, syncPrompt)
			h.assertServicesUntouched()
		})
	}
}

func TestUnusableStatusWithStoppedRPCAsksOnce(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	t.Setenv("MOCK_BLOCK_DIFF", "-84965953")
	h.p.RPCLocal = closedRPC()
	t.Setenv("MOCK_RPC_STATE", "failed")
	code, out := h.run("y\n", h.normalOpts())
	if code != 1 {
		t.Fatal(out)
	}
	reject(t, out, syncPrompt)
	t.Setenv("MOCK_RPC_STATE", "inactive")
	// Explicit negative readings cannot reach the manual exception.
	for _, diff := range []string{"10", "n/a"} {
		t.Setenv("MOCK_BLOCK_DIFF", diff)
		code, out = h.run("y\n", h.normalOpts())
		if code != 1 {
			t.Fatal(out)
		}
		expect(t, out, "Node is out-of-sync")
		reject(t, out, syncPrompt, statusFallback)
	}
	t.Setenv("MOCK_BLOCK_DIFF", "-84965953")
	code, out = h.dryRun(h.keys)
	if code != 0 || h.stateExists() {
		t.Fatal(out)
	}
	expect(t, out, noSyncMessage)
	reject(t, out, syncPrompt)
	code, out = h.run("y\n"+normalStdin(beneficiary, nodeName, "8"), h.normalOpts())
	if code != 0 || strings.Count(out, syncPrompt) != 1 {
		t.Fatal(out)
	}
	expect(t, out, "not verified, confirmed by operator", "Sync verification skipped by operator")
	reject(t, out, "Services and sync verified")
}

func TestStatusFallbackAfterCutover(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	t.Setenv("MOCK_STATUS_AFTER", "1")
	t.Setenv("MOCK_BLOCK_DIFF", "-84965953")
	h.ep.Local.Step = 0
	code, out := h.normalRun()
	if code != 2 {
		t.Fatal(out)
	}
	expect(t, out, statusFallback, "VERIFICATION PENDING")
	reject(t, out, syncPrompt)
	h.ep.Local.Step = 1
	code, out = h.run("", Options{Resume: true})
	if code != 0 {
		t.Fatal(out)
	}
	expect(t, out, statusFallback, "Node is in-sync")
}
