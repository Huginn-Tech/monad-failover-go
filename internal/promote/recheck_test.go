package promote

import (
	"os"
	"testing"

	"github.com/s0urledd/monad-failover-go/internal/testutil"
)

func TestSupersededPlanCannotResumeOffline(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	if code, out := h.run(interruptAtPlan(beneficiary, nodeName, "8"), h.normalOpts()); code != 1 || h.stateValue("last_step") != "6" {
		t.Fatal(out)
	}
	h.ep.Snapshot = testutil.Snapshot(testutil.SnapshotOpts{Seq: "9"})
	if code, out := h.run(resumeStdin, Options{Resume: true}); code != 1 || h.stateExists() {
		t.Fatal(out)
	}
	h.ep.Snapshot = ""
	_, out := h.run(resumeStdin, Options{Resume: true})
	expect(t, out, "No previous run found")
	h.assertServicesUntouched()
}

func TestStopRetryPreservesChangedConfig(t *testing.T) {
	h := newHarness(t)
	h.healthyEnv()
	t.Setenv("MOCK_STOP_FAIL", "1")
	if code, out := h.normalRun(); code != 1 || h.stateValue("cutover_started") != "1" {
		t.Fatal(out)
	}
	os.Unsetenv("MOCK_STOP_FAIL")
	if err := os.WriteFile(h.p.NodeToml, []byte(h.read(h.p.NodeToml)+"\n# edited during interruption\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before := h.liveSHAs()
	code, out := h.run(resumeStdin, Options{Resume: true})
	if code != 1 || h.liveSHAs() != before || !h.stateExists() {
		t.Fatal(out)
	}
	expect(t, out, "Refusing to overwrite it")
}
