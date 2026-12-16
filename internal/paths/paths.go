// Package paths resolves every file, directory and endpoint the tool uses,
// applying the operator's environment overrides.
package paths

import (
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/s0urledd/monad-failover-go/internal/netinfo"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// Paths is the resolved layout for one run.
type Paths struct {
	MonadHome  string
	ConfigDir  string
	NodeToml   string
	EnvFile    string
	SecpKey    string
	BlsKey     string
	PubkeyList string

	BackupRoot string
	LogDir     string

	// Sandbox lets the test suite run unprivileged and StateDirOverride move
	// its state. Only test code sets them: FromEnv never does.
	Sandbox          bool
	StateDirOverride string
	EUID             int

	FoundationBase   string
	FoundationMaxAge time.Duration
	IPURLs           []string
	UptimeMainnet    string
	UptimeTestnet    string

	HealthWait time.Duration
	SyncWait   time.Duration

	// Sync check over RPC, used when monad-status is not installed: this
	// node's endpoint and the public endpoints of each network.
	RPCLocal       string
	RPCRefsMainnet []string
	RPCRefsTestnet []string
	RPCInterval    time.Duration // between the two head readings

	// Overrides lists the operator environment variables that changed a
	// default, as KEY=value, so a run says so before acting on them.
	Overrides []string
}

const (
	DefaultFoundationBase = "https://bucket.monadinfra.com/validator-data"
	DefaultUptimeMainnet  = "https://validator-api.huginn.tech/monad-api/validator/uptime"
	DefaultUptimeTestnet  = "https://validator-api-testnet.huginn.tech/monad-api/validator/uptime"
	DefaultRPCLocal       = "http://127.0.0.1:8080"
	DefaultBackupRoot     = "/var/lib/monad-failover/backup"
	// Not /var/log: on Debian-family hosts with rsyslog it is group-writable
	// (root:syslog 775), which the directory check refuses. /var/lib is
	// root-only everywhere.
	DefaultLogDir = "/var/lib/monad-failover/logs"
)

// Public RPCs of each network, run by the Foundation. Two per network so
// one being down does not leave the sync check without a comparison.
var (
	DefaultRPCRefsMainnet = []string{"https://rpc.monad.xyz", "https://rpc-mainnet.monadinfra.com"}
	DefaultRPCRefsTestnet = []string{"https://testnet-rpc.monad.xyz", "https://rpc-testnet.monadinfra.com"}
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envSeconds(key string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, ui.Die(key + " must be a non-negative number of seconds")
	}
	return time.Duration(n) * time.Second, nil
}

// FromEnv builds the layout for the current process.
func FromEnv() (Paths, error) {
	home := envOr("MONAD_HOME", "/home/monad")
	config := home + "/monad-bft/config"
	p := Paths{
		MonadHome:  home,
		ConfigDir:  config,
		NodeToml:   config + "/node.toml",
		EnvFile:    home + "/.env",
		SecpKey:    config + "/id-secp",
		BlsKey:     config + "/id-bls",
		PubkeyList: home + "/pubkey-secp-bls",

		// Everything the tool writes stays under root-only directories of its
		// own. /opt/monad/backup is the node's own backup location and is
		// never written to.
		BackupRoot: envOr("BACKUP_ROOT", DefaultBackupRoot),
		LogDir:     envOr("LOG_DIR", DefaultLogDir),

		EUID: os.Geteuid(),

		FoundationBase: envOr("FOUNDATION_DATA_BASE", DefaultFoundationBase),
		IPURLs:         netinfo.DefaultIPURLs,
		UptimeMainnet:  DefaultUptimeMainnet,
		UptimeTestnet:  DefaultUptimeTestnet,

		RPCLocal:       DefaultRPCLocal,
		RPCRefsMainnet: DefaultRPCRefsMainnet,
		RPCRefsTestnet: DefaultRPCRefsTestnet,

		// Blocks are well under a second apart; one second between the two
		// head readings shows movement without making the operator wait.
		RPCInterval: time.Second,
	}
	var err error
	if p.FoundationMaxAge, err = envSeconds("FOUNDATION_MAX_AGE", 24*time.Hour); err != nil {
		return p, err
	}
	if p.HealthWait, err = envSeconds("MF_HEALTH_WAIT", 5*time.Second); err != nil {
		return p, err
	}
	if p.SyncWait, err = envSeconds("MF_SYNC_WAIT", 120*time.Second); err != nil {
		return p, err
	}
	if !strings.HasPrefix(p.FoundationBase, "https://") {
		return p, ui.Die(
			"FOUNDATION_DATA_BASE must be an https:// URL.",
			"The validator snapshot read from it is shown in the plan and sets the",
			"lower bound for the sequence, so it is never fetched over plain http.")
	}
	for _, k := range []string{"MONAD_HOME", "BACKUP_ROOT", "LOG_DIR", "FOUNDATION_DATA_BASE", "FOUNDATION_MAX_AGE", "MF_HEALTH_WAIT", "MF_SYNC_WAIT"} {
		if v := os.Getenv(k); v != "" {
			p.Overrides = append(p.Overrides, k+"="+v)
		}
	}
	return p, nil
}
