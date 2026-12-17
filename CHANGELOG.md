# Changelog

## 0.4.7 — 2026-12-17

Less code, the same procedure. For Monad 0.16.7, 0.17.0 and 0.17.1.

- `monad-keystore` and `monad-sign-name-record` are found once, checked up to
  `/` with any link that led to them, and then run by that absolute path.
  Other commands come only from the system directories and the key tools'
  own, never from a directory another account can write to.
- `monad-status` runs as the `monad` user. The script executes `.env`, which
  that account can write.
- Values that belong together are saved in one write. A state file that
  cannot be read stops the run and is not written over.
- Stops during the switch no longer say that nothing was changed or that a
  fresh run is possible.
- The test-only `MF_*` variables are gone; setting one has no effect.

## 0.4.6 — 2026-12-15

One correction to 0.4.5.

- A resume into a cutover that was interrupted before the services were
  stopped no longer says they are stopped and masked. It asks you to check.

## 0.4.5 — 2026-12-15

Security hardening of 0.4.4, for the same Monad versions: no new features,
and the cutover procedure is unchanged.

Placement
- Once the services are stopped, the config directory is opened once, from
  `/` down, following no symbolic link. Every write, rename and check of
  `id-secp`, `id-bls` and `node.toml` goes through that descriptor.
- Before the services are unmasked the path is walked again and must lead
  to the same directory. If it does not, the run stops and starts nothing.
- Copies and checksums of files in the config directory open the file once,
  follow no symbolic link, need a regular file and stop at 16 MiB. `.env`
  and `node.toml` are read the same way, up to 1 MiB.
- The saved `peers.toml` is root-owned, mode `0600`.

Secrets
- The password read from `.env` must open this node's own `id-secp` and
  `id-bls`, in the dry run and before anything is staged.
- `.env` must be a regular file. More than one `KEYSTORE_PASSWORD` line, an
  indented or `export` line, or a space or tab after the value is refused.
- A warning when the key backups you supply, or their directory, belong to
  another account or are open to group or others.
- Each exported backup is read back before it is kept: it must hold a valid
  IKM and the public key in the plan. Otherwise it is discarded and
  `--resume` retries.
- Manual IKM entry needs a terminal. Terminal input not yet read is
  discarded when echo is restored.
- As root, `monad-keystore` and `monad-sign-name-record`, their directories
  up to `/` and every `PATH` entry in front of them must be root-owned and
  not writable by group or others.

What the run shows and trusts
- Text from the snapshot, the uptime API, RPC errors, `node.toml` and the
  signer is reduced to printable characters and capped before it is shown.
- All three IP services are asked and the answers must agree. An answer
  that is not a public address is ignored.
- An implausibly large sequence in the snapshot is treated as unusable, not
  suggested.
- `FOUNDATION_DATA_BASE` must be an `https://` URL.
- Hardening that did not apply and environment overrides are printed again
  after the screen is cleared, so they are in the run log.

Other
- A failed `systemctl enable` is a warning with the command to run. It was
  not reported before.
- The dry run checks the config path and the password, and reports a socket
  table it could not read in full.
- Built with Go 1.26.12.
- Release workflow: actions pinned to commit ids, a tag must be on `main`,
  published files are never replaced.
- docs/recovery.md: the restore steps write as the `monad` user.

Changes an operator may notice
- A config path with a symbolic link in it, or a `.env` that is one, is
  refused. If the link is `/home/monad` or above it, set `MONAD_HOME` to the
  real path.
- The directories of the Monad key tools, and the entries in front of them
  in root's `PATH`, must be root-owned and not writable by group or others.
  A Debian-style `/usr/local` owned `root:staff` and group-writable is
  refused; the message names the directory.
- The dry run opens this node's keystores once, with the password on the
  `monad-keystore` command line as in a live run.
- When the IP services disagree, the run asks for the address.

## 0.4.4 — 2026-12-15

For Monad 0.16.7 and 0.17.0. Everything listed under 0.4.4-rc.1 and
0.4.4-rc.2 below, and two fixes from the interruption tests.

What was run where
- Testnet, Monad 0.17.0, a test validator: dry run, plan rejection, the
  move to a second server with no block missed (rc.1), and the move back
  (rc.2), voting within a minute.
- Test VMs with stand-ins for the Monad tools: reboot during the switch and
  `--resume`; sudden power loss during the switch; the warning for a
  recent start; the early stop when peers do not answer.
- Not run: a mainnet validator. The procedure and the tool are the same
  there.

Since 0.4.4-rc.2
- The staged keys and config are written through to disk before the switch
  begins. After a sudden power loss they could come back empty: the
  services stayed masked, but `--resume` could not finish.
- A staged file that no longer matches once the switch has begun is no
  longer reported with "Nothing has been changed on the live node". The
  message says the cutover had begun, that the services must stay stopped,
  and where the previous identity is.

## 0.4.4-rc.2 — testnet candidate

From the first testnet run of 0.4.4-rc.1. A node moved to the validator key
four minutes after it had started was not answered by its peers: they still
tied the address to the key it started with. The record, sequence and
signature were correct. Nothing in signing or the config layout changes.

- The dry run and the plan warn when `monad-bft` started less than 15
  minutes ago. A warning, not a stop.
- The node's `peers.toml` is saved next to the identity backup once the
  services are stopped. A node nobody answers empties that file. A missing
  file or a failed copy does not stop the run.
- After the start the run reads the consensus log: pings sent, none
  answered and no sync ends the wait at about 40 seconds with exit code 2
  and the reason, instead of two silent minutes. Without those log lines the
  wait is as before.
- The sync wait prints its progress.
- docs/recovery.md: what to do when peers do not answer after the cutover.

## 0.4.4-rc.1 — testnet candidate

For Monad 0.16.7 and 0.17.0. Not yet run on a live network; the test run it
has to pass is in docs/testnet-017.md. Includes what was prepared as 0.4.3,
which was never released.

Monad 0.17.0
- The name record is still signed by hand: automatic signing is not in
  0.17.0. The signer is asked for exactly what node.toml states, in both
  layouts the node accepts: `self_address = "IP:8000"`, and `self_address =
  "IP"` with `self_tcp_port = 8000`, with or without the legacy UDP port.
  The Foundation's published config uses the second, without UDP.
- `monad-rpc` is optional. A node without the unit migrates; a masked or
  stopped RPC stays that way and is never enabled.
- The Foundation validator data is read again: its timestamp field was
  renamed and the lookup had stopped working, so no sequence was suggested.

Before the cutover begins
- The preparation stops when the Foundation lists the SECP key with a
  different BLS key, and removes what it staged. There is no override.
- A masked `monad-bft` or `monad-execution`, a config layout the tool does
  not sign for, and custom ports are refused, in the dry run too. Each
  refusal names the file or unit and the command to run.
- `--resume` looks again at the plan: this node's files against their
  backup, the units, the public IP and the published sequence. A changed IP
  requires a fresh plan. A published sequence at least as high as the
  prepared one invalidates that plan even if the next lookup fails.
  An unreachable snapshot or IP service is a warning, not a stop.
- The signer's output is a closed set of fields: a line the tool does not
  write to node.toml stops the run at signing.
- `--dry-run` fails when the given backup directory lacks a valid backup
  file. `--backup-dir` followed by another flag is refused.
- Check the block difference before trusting `monad-status`. Retry technical
  failures over RPC. Explicit negative results still stop promotion.
- When the script cannot measure sync and local RPC is stopped, a dry run
  warns. A live run asks once before cutover and shows approval in the plan.

After the cutover has begun
- A partial swap or a manual start after a failed start can be resumed
  even when the snapshot or the IP service is unreachable.
- Resume protects edits to files awaiting replacement. Declining a restart
  leaves service state unchanged, including services already running.
- Both keystores must open with the current `KEYSTORE_PASSWORD` before
  anything is placed or started.
- Every verification checks both keys, even after export. Backups are exported
  once. Operators can edit `node.toml` once the validator runs here.
- Resume checks for sync sources again. An approved skip with no source
  finishes with a warning. Pending sync still returns exit code 2.

Other
- The confirmation shows `systemctl disable --now` for the old validator:
  `stop` alone does not survive a reboot.
- The plan shows the config layout the record was signed for.
- The check for the RPC sync fallback needs a public RPC whose head advances.
- After the export, `/home/monad/pubkey-secp-bls` is rewritten with the
  validator's public keys in the install guide's format.

## 0.4.3 — 2026-09-15 (not released; part of 0.4.4-rc.1)

Checked against the official migration procedure step by step; the flow
matches it. Two small things it did not cover:

- `/home/monad/pubkey-secp-bls`, the public-key listing the install guide
  keeps, is rewritten after the key export with the validator's keys in the
  guide's format. The node does not read it; a stale copy only misleads.
  Best effort: a failure is a warning.
- README: validated with Monad 0.16.x and the signer flags it needs; the
  old server must not come back with the validator's `node_name`; the
  uninstall section says what is under `/var/lib/monad-failover/`.

## 0.4.2 — 2026-09-15

- Public IP detection works again: the root of `ifconfig.me` answers a Go
  client with a web page, not the address. The tool now asks
  `ifconfig.me/ip`, then `api.ipify.org`, then `icanhazip.com`, and takes
  the first valid answer.
- When every service fails, the address is asked for in phase 2, before
  any key is imported, instead of stopping the run at signing. `--public-ip`
  still overrides detection, and a resume with it carries on.
- The dry run reports the detected address, or warns that the run will ask.

## 0.4.1 — 2026-09-15

- Run logs go to `/var/lib/monad-failover/logs/`, not `/var/log`. On
  Debian-family hosts with rsyslog, `/var/log` is group-writable
  (`root:syslog`, mode 775) and the directory check refused it. Everything
  the tool writes now sits under `/var/lib/monad-failover`, which is
  root-only on every distribution, so a stock host needs no permission
  change. The refusal message no longer suggests changing the mode of a
  system directory.

## 0.4.0 — 2026-09-15

The tool no longer writes under `/opt/monad`.

- The identity backup taken before cutover and the key backups re-exported
  after it go to `/var/lib/monad-failover/backup/`, the run log to
  `/var/log/monad-failover/`. Both are root-only directories of the tool's
  own, so the permissions of `/opt/monad` no longer matter and this node's
  existing backups are never renamed. `BACKUP_ROOT` and `LOG_DIR` still
  override the locations.
- The validator's backups are read only from where the operator points:
  `--backup-dir`, or the directory asked for in the run. There is no
  default; the only directory the tool could have offered held this node's
  own keys. The dry run says so when no `--backup-dir` is given instead of
  checking the wrong files.
- The RPC sync check waits one second between its two head readings
  instead of three, and validates each public reference once.
- A run of 0.3.x interrupted after cutover records its backup under the
  old location; resume it with `BACKUP_ROOT=/opt/monad/backup`.

## 0.3.2 — 2026-09-15

- The dry run checks the backup and log roots the way the live run does:
  a symlink, a foreign owner or a directory other users can write to
  anywhere above them is a blocking finding, reported with the directory,
  its mode and the fix. The live run's refusal names the same fix and the
  environment variable that points elsewhere. On a standard install this
  is `/opt/monad` left group- or world-writable.

## 0.3.1 — 2026-09-15

Two adjustments to the RPC sync check, released so the README on main
describes a tagged build again.

- The second reading takes the public references first and the local head
  last, so the time the reference calls take counts in the node's favour.
  With that, the lag allowed is 5 blocks instead of 50; a local head more
  than 50 blocks past every reference still means the references are
  stale, not that the node is ahead.
- An in-sync node prints the same short line whatever the source:
  `Node: in-sync (block difference: N)`.

## 0.3.0 — 2026-09-15

Sync is judged over RPC when `monad-status` is not installed. The manual
"continue without sync check?" prompt is gone.

- Without `monad-status`, the node's own RPC (`127.0.0.1:8080`) is compared
  with the Foundation's public RPCs of the network: the chain id must match,
  the local head, read after the references, must be within 5 blocks of the
  network head, and it must advance between two readings three seconds
  apart. `eth_syncing` is read
  but never trusted on its own: the Monad RPC answers `false` for it
  unconditionally. A node that cannot be compared (RPC not answering,
  public RPCs unreachable) is "unverified" and the run stops before
  cutover rather than assuming sync.
- After cutover the same check runs inside the sync window; an unverified
  reading is retried and ends as "verification pending", as it did with
  `monad-status`, never as success.
- The dry run reports one sync result instead of two warnings about the
  missing tool, and says only "valid IKM format" for the backup files,
  with a note that the derived public keys are compared in the plan.
- Test doubles include JSON-RPC nodes; the flow tests cover the RPC path
  before and after cutover, a node behind, stalled or on another chain,
  and unreachable endpoints.

## 0.2.2 — 2026-09-14

- Use one plan confirmation for both interactive and flag-based migrations.
  The instruction to stop the old validator appears directly above it;
  confirming starts cutover without a separate STOPPED prompt.
- Keep the default answer as no. Interrupted input preserves the prepared
  run for resume; rejecting a fresh plan clears its staging and state.
- Update the README, reboot procedure and flow regression tests.

## 0.2.1 — 2026-09-14

Fixes from a pre-testnet audit. The cutover sequence is unchanged.

- Preflight and the dry run check that systemd knows the three units and
  that their unit files can be masked. A unit file under
  `/etc/systemd/system`, which `systemctl mask` cannot override, is refused
  before anything is stopped instead of at cutover with the old validator
  already down.
- `systemctl stop` has its own 15-minute deadline; execution can take
  minutes to flush on shutdown. A stop that still outlives it leaves the
  run resumable with nothing swapped.
- Ctrl-C and SIGTERM restore the terminal (hidden input turns echo off) and
  print the resume hint. Every step records its progress before it acts, so
  an interrupt anywhere is safe.
- A resume names the command-line inputs it does not use because their step
  already ran.
- `chain_id` in node.toml must agree with `network_name` (10143 for
  testnet, 143 for mainnet); a config edited by hand is refused.
- A `--public-ip` in a private, loopback or reserved range is warned about
  at signing and in the plan.
- Operator environment overrides in effect (`MONAD_HOME`, `BACKUP_ROOT`,
  `LOG_DIR`, `FOUNDATION_DATA_BASE` and the timing variables) are announced
  at start.
- The snapshot lookup compares the SECP key the same way as the BLS key,
  ignoring case and a `0x` prefix.
- Test doubles answer in the real tools' shapes: 66-hex SECP and 96-hex BLS
  keys without a prefix, and `systemctl show` honours the property asked
  for. The Foundation's published mainnet and testnet node.toml are
  fixtures; the migration runs over both and must leave every line it does
  not own unchanged.

## 0.2.0 — 2026-09-14

Plan and apply. The per-step questions are gone; one plan is shown and
confirmed before the switch.

- `--beneficiary`, `--node-name` and `--seq` give the inputs on the command
  line; whatever is missing is asked for. Flags are validated before the run
  starts and never skip a confirmation.
- Phase 7 shows the plan: hostname, network, public IP, address and ports,
  both public keys in full, what the Foundation snapshot knows about them,
  sequence, beneficiary and node name, each with where it came from (flag,
  entered, kept from node.toml, suggested by the snapshot). Then
  `proceed with this plan?` and `STOPPED`. The separate key, beneficiary and
  `proceed with cutover?` questions are removed.
- Rejecting the plan removes the staged files and the run state; the node is
  untouched and the next run starts clean. Once a cutover has begun, a
  rejection changes nothing and points at `--resume` and the identity backup.
- `--resume` shows the plan again, from the recorded state.
- The plan names the validator the snapshot lists for these keys. Keys the
  snapshot does not list, or a BLS key that differs from the listed entry,
  are warned about as a likely wrong backup. Snapshot names are stripped of
  control characters before they are printed.
- A `--public-ip` that differs from the address the host reports is warned
  about at signing and in the plan. On a resume after signing, a new
  `--public-ip` is reported as ignored.
- Tests for each item; the flow tests follow the new prompt order.

## 0.1.1 — 2026-09-14

Fixes from a code review before testnet validation. No new prompts or flags.

- A failed `systemctl stop` or a failed state query stops the run before any
  file is swapped; an unknown service state is never read as stopped.
- `monad-status` that exits non-zero is not evidence of sync, whatever it
  printed; subprocess calls carry deadlines and the post-cutover sync window
  is measured in real time.
- Key backups are written through uniquely named private temporary files
  with fsync and rename; backup and log directories are refused when they
  are symlinks, foreign-owned or reachable through a writable ancestor.
  Earlier exports are kept under unique `.bak` names.
- Preparation no longer touches the ownership or mode of the live config
  directory, `.env` or key files. Placement sets and checks ownership and
  mode on the three placed files, and checks them again before unmasking.
- Config values are read with TOML quoting and comment rules and must be
  unique in their table; a kept beneficiary is validated as an address before
  it is recorded. The operator can still type a beneficiary when the config
  has none.
- Signer output must carry the requested address and ports, a 130-hex-digit
  signature and a sequence within range, once each; the staged config is
  read back and compared before "patched and verified".
- Terminal input goes through a fixed buffer this code owns; consumed lines
  are zeroed from it. Hardening measures that did not apply are printed at
  start instead of being silently ignored.
- Regression tests for each item, including root-only ownership checks.


## 0.1.0 — 2026-09-14

First release.

- Single static linux/amd64 binary built from the Go standard library only.
  The build is reproducible; the README carries the release checksum and CI
  fails when the two drift apart.
- Eight-phase migration: preflight, host confirmation, backup of the target's
  identity, validator key import into protected staging, configuration on a
  staging copy, name record signing, cutover behind two typed confirmations,
  verification with fresh key backups. Every phase is resumable.
- Safeguards: units masked before the swap so a reboot cannot start a
  half-swapped node; checksums recorded at confirmation and never refreshed
  from disk; each file placed through a single `O_EXCL` open, verified before
  and after the rename; root-owned state with every field validated before
  use; an exclusive lock for the whole run; a started cutover refuses a fresh
  run.
- Run-time requirements: `systemctl`, `monad-keystore`,
  `monad-sign-name-record` and, for sync checks, `monad-status`.
- Test suite of 104 functions, including in-process flow tests that drive the
  full migration against mock Monad binaries and inject faults between file
  placements. Runs without root, network or systemd.
- Secrets are held as bytes and zeroed after use; free memory is returned to
  the kernel after every command that carried a secret; the process cannot
  dump core, is not dumpable and, as root, is never paged out to swap.
- Not yet used on a live network.
