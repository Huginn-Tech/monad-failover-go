package paths

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/s0urledd/monad-failover-go/internal/ui"
)

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"MONAD_HOME", "BACKUP_ROOT", "LOG_DIR", "FOUNDATION_DATA_BASE", "FOUNDATION_MAX_AGE", "MF_HEALTH_WAIT", "MF_SYNC_WAIT"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
}

func TestDefaults(t *testing.T) {
	clearEnv(t)
	// Earlier versions read these for their test suite; now nothing does.
	for _, k := range []string{"MF_ALLOW_NONROOT", "MF_STATE_DIR", "MF_IP_URL", "MF_UPTIME_API_BASE", "MF_RPC_LOCAL_URL", "MF_RPC_REFERENCE_URLS"} {
		t.Setenv(k, "/tmp/x")
	}
	p, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if p.MonadHome != "/home/monad" || p.NodeToml != "/home/monad/monad-bft/config/node.toml" ||
		p.EnvFile != "/home/monad/.env" || p.BackupRoot != "/var/lib/monad-failover/backup" || p.LogDir != "/var/lib/monad-failover/logs" ||
		p.FoundationBase != DefaultFoundationBase || p.UptimeMainnet != DefaultUptimeMainnet || p.RPCLocal != DefaultRPCLocal ||
		len(p.IPURLs) != 3 || len(p.RPCRefsTestnet) != 2 || p.RPCRefsTestnet[0] != "https://testnet-rpc.monad.xyz" || p.RPCInterval.Seconds() != 1 ||
		p.HealthWait.Seconds() != 5 || p.SyncWait.Seconds() != 120 || p.FoundationMaxAge.Seconds() != 86400 {
		t.Errorf("defaults: %+v", p)
	}
	if p.Sandbox || p.StateDirOverride != "" {
		t.Error("the environment opened the test sandbox")
	}
}

func TestOperatorOverridesAlwaysApply(t *testing.T) {
	clearEnv(t)
	t.Setenv("MONAD_HOME", "/srv/monad")
	t.Setenv("BACKUP_ROOT", "/srv/backup")
	t.Setenv("FOUNDATION_DATA_BASE", "https://mirror.example/validator-data")
	t.Setenv("FOUNDATION_MAX_AGE", "3600")
	p, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if p.SecpKey != "/srv/monad/monad-bft/config/id-secp" || p.BackupRoot != "/srv/backup" ||
		p.FoundationBase != "https://mirror.example/validator-data" || p.FoundationMaxAge.Seconds() != 3600 {
		t.Errorf("overrides: %+v", p)
	}
	if got := strings.Join(p.Overrides, " "); got != "MONAD_HOME=/srv/monad BACKUP_ROOT=/srv/backup FOUNDATION_DATA_BASE=https://mirror.example/validator-data FOUNDATION_MAX_AGE=3600" {
		t.Errorf("overrides not reported: %q", got)
	}
}

func TestNoOverridesReportedByDefault(t *testing.T) {
	clearEnv(t)
	p, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Overrides) != 0 {
		t.Errorf("overrides reported: %v", p.Overrides)
	}
}

func TestBadDurationsAreRefused(t *testing.T) {
	for _, k := range []string{"FOUNDATION_MAX_AGE", "MF_HEALTH_WAIT", "MF_SYNC_WAIT"} {
		clearEnv(t)
		t.Setenv(k, "soon")
		if _, err := FromEnv(); err == nil {
			t.Errorf("%s=soon accepted", k)
		}
	}
}

// The snapshot location may be moved, but it is read over TLS only.
func TestFoundationBaseMustBeHTTPS(t *testing.T) {
	for _, v := range []string{"http://mirror.example/validator-data", "mirror.example/validator-data", "file:///tmp/snapshots", "HTTP://mirror.example"} {
		clearEnv(t)
		t.Setenv("FOUNDATION_DATA_BASE", v)
		_, err := FromEnv()
		var f *ui.Fatal
		if !errors.As(err, &f) || f.Msg != "FOUNDATION_DATA_BASE must be an https:// URL." {
			t.Errorf("%s: got %v", v, err)
		}
	}
}
