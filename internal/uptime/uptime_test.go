package uptime

import (
	"strings"
	"testing"

	"github.com/s0urledd/monad-failover-go/internal/testutil"
)

func TestParse(t *testing.T) {
	rep, ok := Parse([]byte(testutil.UptimeActive(testutil.MockSecp)))
	if !ok || rep.Name != "MockVal" || rep.Status != "active" || rep.UptimePercent != "100" ||
		rep.Finalized != "356" || rep.Timeout != "0" || rep.LastRound != "87138952" {
		t.Errorf("healthy: ok=%v %+v", ok, rep)
	}

	rep, ok = Parse([]byte(`{"success":true,"uptime":{"validator_name":"MockVal","status":"inactive","uptime_percent":0,"finalized_count":0,"timeout_count":0,"last_round":null}}`))
	if !ok || rep.Status != "inactive" || rep.LastRound != "" || rep.UptimePercent != "0" {
		t.Errorf("null last_round: ok=%v %+v", ok, rep)
	}

	rep, ok = Parse([]byte(`{"success":true,"uptime":{}}`))
	if !ok || rep != (Report{}) {
		t.Errorf("empty uptime: ok=%v %+v", ok, rep)
	}

	if _, ok = Parse([]byte(`{"success":false}`)); ok {
		t.Error("success=false accepted")
	}
	if _, ok = Parse([]byte(`not json`)); ok {
		t.Error("garbage accepted")
	}
	if _, ok = Parse([]byte(``)); ok {
		t.Error("empty accepted")
	}
	// fields at the top level are found too
	rep, ok = Parse([]byte(`{"success": true, "status": "active", "uptime_percent": 99.5}`))
	if !ok || rep.Status != "active" || rep.UptimePercent != "99.5" {
		t.Errorf("top-level fields: ok=%v %+v", ok, rep)
	}
}

// The report is printed as it comes. Text arrives without escape sequences
// and with a bounded length; a figure that is not one arrives empty and is
// shown as unknown.
func TestParseMakesFieldsSafeToPrint(t *testing.T) {
	rep, ok := Parse([]byte(`{"success":true,"uptime":{"validator_name":"\u001b[2JEvil\u202e\u0007Val","status":"\u001b]0;x\u0007active\r\n",` +
		`"uptime_percent":"99\u001b[31m","finalized_count":"12; rm -rf","timeout_count":-1,"last_round":1e9}}`))
	if !ok || rep.Name != "[2JEvilVal" || rep.Status != "]0;xactive" ||
		rep.UptimePercent != "" || rep.Finalized != "" || rep.Timeout != "" || rep.LastRound != "" {
		t.Errorf("escapes and junk: ok=%v %+v", ok, rep)
	}

	long := strings.Repeat("N", 5000)
	rep, ok = Parse([]byte(`{"success":true,"validator_name":"` + long + `","status":"` + long + `","uptime_percent":"1.2.3","finalized_count":` +
		strings.Repeat("9", 5000) + `,"timeout_count":"7","last_round":" 5"}`))
	if !ok || rep.Name != strings.Repeat("N", 64) || rep.Status != strings.Repeat("N", 32) ||
		rep.UptimePercent != "" || rep.Finalized != "" || rep.Timeout != "7" || rep.LastRound != "" {
		t.Errorf("endless values: ok=%v name=%d status=%d %q %q %q %q", ok, len(rep.Name), len(rep.Status),
			rep.UptimePercent, rep.Finalized, rep.Timeout, rep.LastRound)
	}

	// figures as the API sends them, and as strings
	rep, ok = Parse([]byte(`{"success":true,"uptime":{"uptime_percent":99.86,"finalized_count":"356","timeout_count":4,"last_round":87138952}}`))
	if !ok || rep.UptimePercent != "99.86" || rep.Finalized != "356" || rep.Timeout != "4" || rep.LastRound != "87138952" {
		t.Errorf("figures: ok=%v %+v", ok, rep)
	}
}
