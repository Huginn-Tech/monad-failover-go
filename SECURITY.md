# Security

## What this tool does, and what it doesn't

`monad-failover` runs as root on a Monad full node during a validator migration.
It is a single static binary built from this repository with no third-party
modules; every import is from the Go standard library. Concretely, it:

- reads `KEYSTORE_PASSWORD` from `/home/monad/.env` (by parsing the one line, not
  by executing the file) and reads your `secp-backup` / `bls-backup` files.
  The `.env` must be a regular file, not a symbolic link, of at most 1 MiB. A
  file with more than one `KEYSTORE_PASSWORD` assignment, an indented or
  `export` line, or a space or tab after the value is refused. The value read
  is proven by opening this node's own `id-secp` and `id-bls` with it, in the
  dry run and before anything is staged
- writes only under `/home/monad/monad-bft/config`, to
  `/home/monad/pubkey-secp-bls` (the public-key listing of the install guide)
  and under its own root-only directory `/var/lib/monad-failover` (resume
  state, staging, the identity backup, the re-exported key backups and the
  run logs)
- manages only the `monad-bft`, `monad-execution` and `monad-rpc` systemd units
- runs `systemctl`, `journalctl`, `monad-keystore`, `monad-sign-name-record`,
  `monad-status` and `clear` with argument vectors, never through a shell.
  As root, a run is refused unless `monad-keystore` and
  `monad-sign-name-record`, their directories and every directory above them
  up to `/`, and every `PATH` entry in front of them, are root-owned and not
  writable by group or others
- makes four kinds of outbound requests: `ifconfig.me/ip`,
  `api.ipify.org` and `icanhazip.com` (HTTPS; all three are asked, an answer
  that is not an IPv4 address or is a private, loopback or link-local one is
  ignored, and the remaining answers must name the same address, or
  detection fails)
  to detect the server's public IPv4 (compared with an explicit `--public-ip`); Monad Foundation's
  validator snapshot (`bucket.monadinfra.com/validator-data/<network>.json`,
  HTTPS) to read the last published name record sequence for your key, which
  sets a lower bound for the new sequence; when `monad-status` is
  missing or fails to provide a usable reading, JSON-RPC calls (`eth_chainId`, `eth_blockNumber`,
  `eth_syncing`) to this node's own RPC on `127.0.0.1:8080` and to the
  Foundation's public RPCs of the network (`rpc.monad.xyz`,
  `rpc-mainnet.monadinfra.com`, `testnet-rpc.monad.xyz`,
  `rpc-testnet.monadinfra.com`, HTTPS) to judge sync; and the monval uptime
  API (`validator-api.huginn.tech`, operated by Huginn) after cutover for a
  historical view of the validator identity. The lookup includes its public SECP key in
  the URL. As with any HTTPS request, the endpoint also sees the caller's IP.
  An unreachable snapshot never blocks a run. When IP detection fails before
  signing, the run asks for the address (`--public-ip` gives it up front).
  All of these requests use Go's standard HTTP client, which honours
  `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` from the environment and
  follows redirects, though never from https to another scheme
- reads `/proc/net/tcp` and `/proc/net/tcp6` in the dry run to report RPC
  ports listening on non-loopback addresses, and `/proc/uptime` to tell how
  long `monad-bft` has been running

It contains no telemetry and never transmits your keys or password anywhere.
The process runs with umask `077`, so every file it creates (key backups,
resume state, staging, logs) starts private, and the keystore
password is never written alongside the encrypted keystores.

`secp-backup` and `bls-backup` contain **unencrypted secret IKM**, both when you
provide them and when the tool exports fresh copies after cutover. Anyone with
those files can reconstruct the validator keys without the keystore password.
Their private file permissions are not encryption. Store off-server copies in
an encrypted vault and restrict access to copies left on the node. The dry run
and the key import warn when the backup files you supply, or their directory,
belong to another account or are open to group or others; that is a warning,
not a stop. Each exported backup is read back before it is kept and must hold
a valid IKM and the public key the plan confirmed. The separate
`failover-<timestamp>/` directory holds this target's original encrypted
keystores and config; it is not a backup of the incoming validator identity.

## One honest caveat: process arguments

The Monad key tools take the password and IKM as command-line flags
(`monad-keystore --password ... --ikm ...`). While those child processes run, their
arguments are visible in `/proc/<pid>/cmdline` to any local user. This is a property
of the Monad CLI, not something this tool can avoid. On a validator you should
already treat local access as full compromise, but if you want defence in depth,
mount `/proc` with `hidepid=2` so process arguments are not readable across users.
Audit or monitoring software that records the arguments of every process
captures them as well, and `hidepid` does not change that. The dry run and
the start of a live run each open this node's own keystores this way, so the
password is on a command line there too.

The tool itself never echoes or logs the password or IKM. Manual IKM entry is
read with terminal echo off; a live run refuses it when its input is not a
terminal, and terminal input not yet read is discarded when echo is restored.
The error output of every key-tool invocation that carries a secret on its
command line is discarded, and its standard output is discarded, parsed or,
for an export, written to the backup file. The raw output never reaches the
run log. What can reach it are values parsed out of that output and checked
for their shape (the public keys, the signed address and sequence) and, when
the signer's output is refused, the one field name or value that was refused,
reduced to printable characters and at most 64 of them.

## A second caveat: secrets in memory

The keystore password and the IKM pass through this process. What the tool
does about that inside its own memory:

- Both are held as byte buffers and are turned into strings only for the
  instant a child process's argument vector is built. The byte buffers this
  code manages are zeroed after use: the `.env` contents, the backup file
  contents, a typed IKM, the parsed values, and the output of
  `monad-keystore recover`, which carries the secret alongside the public
  key. That output is read into one fixed buffer, and output that fills it
  is refused, not read into a larger one. An exported backup goes from the
  tool straight to its file. It is read back to be verified and again for
  the public-key listing, each time into a buffer that is zeroed, and only
  the public-key line is ever made a string. Terminal input is read through
  one fixed buffer this code owns, and a consumed line is zeroed out of it
  at once. The password buffer is zeroed when the run ends. A run ended by a
  signal, Ctrl-C included, exits without zeroing these buffers.
- After every command that carried a secret on its argument vector, the
  garbage collector runs and free memory is returned to the kernel.
- Core dumps are disabled and the process is made non-dumpable; as root,
  memory locking is attempted so nothing pages out to swap. Each of these is
  best effort: a failure is printed before the run starts, and a live run
  prints it again after it has cleared the screen, so it is in the run log;
  the run continues. The memory lock and the non-dumpable flag apply to this
  process, not to the Monad tools it runs.

What it cannot do: the copy Go makes of each argument for `execve` belongs to
the runtime. It is collected, not zeroed, and can stay in a reused page until
something overwrites it. A memory image of the process taken while a key
command runs, or shortly after, can contain the values. Anyone able to take
such an image is root, and root already holds the password in `.env` and the
IKM in the backup files; the measures above reduce exposure through core
dumps and swap and are not an unconditional guarantee. A VM snapshot is
outside their reach.

## Resume state is a root trust boundary

A resume run reads its saved state back and acts on it while running as root:
the state names the sequence number to sign, the IP to publish, and the
directory a failed step tells the operator to restore from. Whoever can write
that file can steer the run, so the file must not be writable by anyone but root.

For that reason the state lives in `/var/lib/monad-failover`, owned `root:root`
and mode `0700`, with the state file itself `0600`. It is not under
`/home/monad`, which the unprivileged `monad` service account owns. The install
instructions place the binary in root-owned `/usr/local/bin` on the same
grounds. On startup the tool:

- refuses to run if the state directory is not owned by root, or if the
  directory or the state file is a symlink, or the state file is not a regular
  file (an unprivileged user could otherwise pre-stage a symlink to redirect a
  root write); an existing directory whose mode is not exactly `0700` is
  refused, never repaired and then trusted;
- writes state atomically through a uniquely named temporary file created
  inside that directory (`os.CreateTemp`, `O_EXCL`), fsynced and renamed over
  the old file, never a predictable name;
- validates every field it reads back against a narrow shape before use: the
  step counter is a closed `1`–`8` range, not just digits, because an
  out-of-range value would satisfy every completed-step check and skip the
  whole migration to a fake completion; a key that appears twice in the file
  is refused rather than read as its first line;
- refuses, rather than silently migrating, any state left by an older version
  under `/home/monad/.monad-failover`: that path is writable by the `monad`
  account, so it is treated as untrusted and left in place for you to inspect;
- refuses the test-only overrides `MF_STATE_DIR`, `MF_IP_URL`,
  `MF_UPTIME_API_BASE`, `MF_RPC_LOCAL_URL` and `MF_RPC_REFERENCE_URLS` in a
  live (root) run instead of ignoring them, so a stray variable can never be
  assumed honoured. `MONAD_HOME`, `BACKUP_ROOT`, `LOG_DIR`,
  `FOUNDATION_DATA_BASE`, `FOUNDATION_MAX_AGE`, `MF_HEALTH_WAIT` and
  `MF_SYNC_WAIT` are honoured as root. Each one that is set is printed
  before the run starts, and a live run prints it again after it has cleared
  the screen, so it is in the run log. `FOUNDATION_DATA_BASE` must be an
  `https://` URL; only the unprivileged test suite may use another;
- refuses a config path that has a symbolic link in it, a `.env` that is not
  a regular file or whose `KEYSTORE_PASSWORD` line can be read two ways, a
  password that does not open this node's own keystores, and a key tool
  another account could replace. A run refuses each before it changes
  anything, and the dry run reports each as a failed check.

Do not remove resume state just to bypass a refusal. If it cannot safely be
resumed, follow [manual recovery](docs/recovery.md) before starting a fresh run.

## How a cutover cannot leave a half-swapped node

The three files that make up this node's identity (`id-secp`, `id-bls` and
`node.toml`) cannot be swapped in one atomic step, so the run is built so that
every point it can be interrupted is recoverable:

- Staging lives in `/var/lib/monad-failover/staging`, owned by root and mode
  `0700`, not in the config directory. That directory belongs to the `monad`
  account, so anything staged there could be replaced between the checksum
  check and the rename.
- Each staged file is checksummed when it is created; the plan you confirm at
  cutover covers exactly that content. The recorded value is never refreshed
  from disk, so a file changed after your confirmation is refused rather than
  accepted as the new expected content.
  Symlinks and non-regular files are refused.
- Placement copies the verified content into the destination directory, checks
  it again there, and only then renames it, so the final step is a rename
  within one filesystem and cannot be interrupted half-written. A move from the
  staging filesystem straight to the config filesystem would be a copy, not an
  atomic rename. The temporary file is created and written in a single open
  with `O_CREAT|O_EXCL|O_WRONLY` at mode `0600`: creating it and then reopening
  it by name would leave a window in which the name could be replaced with a
  symlink and the write would follow it, and no checksum afterwards can undo a
  write to the wrong file. The file is fsynced before the rename. The live file
  is checked once more after the rename.
- The destination directory belongs to the `monad` account, which could move
  it aside and leave a symbolic link at its path. So after the services are
  stopped the config directory is opened once, component by component from
  `/`, following no symbolic link, and every step on the three files goes
  through that descriptor: create, owner and mode, write, fsync, rename, the
  re-read and the removal of a leftover temporary file. Root never writes
  outside the directory it opened. Before the units are unmasked, the
  checksums and the owner, group and mode are read through the same
  descriptor, and the path is walked again and must lead to the same
  directory (device and inode). If it does not, the run stops and unmasks
  and starts nothing.
- One boundary is not closed and is worth stating plainly: the `monad`
  account still owns the directory. It can change the files, or swap the
  directory, after that last check and before the node opens its files by
  path, so this is not a privilege boundary against that account for the
  node's own start. Reads made before the directory is opened, such as the
  identity backup and the reading of `.env` and `node.toml`, go by path, and
  only the last component is protected against a symbolic link there.
  Operators who want more can make the config directory itself root-owned,
  with the `monad` account holding read and execute only; the manual restore
  in [docs/recovery.md](docs/recovery.md) then needs root's
  `install -o monad -g monad` form.
- The node's `peers.toml` is saved through the same descriptor once the
  services are stopped; the copy is root-owned, mode `0600`. Every copy or
  checksum of a file in the `monad`-owned directory opens it once without
  following a symbolic link, requires a regular file and stops at 16 MiB.
- The units are masked before the swap and unmasked only once every file is in
  place. A plain stop is not enough: the units are normally enabled, so a reboot
  between two renames would otherwise bring the node up with a mixed identity.
  The mask is persistent, because a `--runtime` mask does not survive a reboot,
  and the run verifies the mask actually took effect before touching anything.
  What was already masked is recorded before the first mask is applied, so an
  interruption in between cannot make a resume read this run's own masks as
  yours. Units you had masked yourself are left masked, and not started.
- Placing the files and bringing the services up are two separately resumable
  stages. An interruption after the swap resumes into the bring-up, so the units
  cannot be left masked with nothing to unmask them. An unmask that does not
  take effect is never recorded as done.
- Before the units are unmasked and started, all three live files are checked
  against the recorded checksums again. The swap may have happened in an earlier
  run, and anything that changed in between must not be started: the run stops
  and points at the backup instead.
- The whole live run holds an exclusive `flock`. A second run is refused before
  it reads or writes any state.
- Once a cutover has begun that fact is recorded, and a later run without
  `--resume` refuses to start fresh over an unfinished swap.

An interrupt (Ctrl-C or SIGTERM) restores the terminal, prints the resume
command and exits. Nothing is undone: every step records its progress before
it acts, so the run continues from that record with `--resume`.

A saved stage records progress. Check systemd and the journal separately
to determine whether services started. On an interrupted swap, `--resume`
checks files still awaiting replacement against the original backup. It stops
if they changed. Files already placed must match the staged checksums.

## Reading the Foundation snapshot

The sequence suggestion comes from Monad Foundation's published validator data.
The document is decoded as a whole with the standard JSON decoder; a truncated
response, or one with data after the document, is refused before any of it is
used. The snapshot's network and chain id must be the ones this node is on and
its timestamp must be recent. The entry must match your SECP key exactly and be
unique, and its BLS key must match the key you imported. A validator with no
published record is reported as unknown, never as sequence zero, and a sequence
outside the range a JSON number carries intact is refused. So is one at the top
of that range, which leaves no higher value to sign: it is treated as unusable,
not suggested. A conflicting BLS key blocks the preparation and removes what
was staged. A missing or unusable snapshot permits manual input and never
blocks a run.

Text taken from the snapshot, from the uptime API, from RPC errors, from
`node.toml` and from the signer's output is reduced to printable characters
and capped in length before it is shown. `FOUNDATION_DATA_BASE`, if set, must
be an `https://` URL.

Before cutover, `--resume` discards a plan if a new IP detection contradicts
the signed address or the published sequence reaches the planned value. A later snapshot outage cannot revive it. Once the
switch begins, the tool can finish placing files without the snapshot or IP
service. During an unfinished swap a superseded sequence triggers a warning.
Operator confirmation cannot establish the remote host's state independently.

## Services active is not the same as validating

After the swap, consensus and execution must report active. RPC is restarted and checked
only if it is installed and was active and unmasked before. Its boot policy is preserved. Missing required services fail with recovery steps. Sync is a
separate question and gets a bounded window of its own. If the
node has not caught up in that window the run reports the cutover as complete
with verification pending, keeps the resume state and exits with code 2.

A failed comparison can produce a misleading `in-sync` reading when the
external block number becomes zero. The tool checks the difference against
the script’s lag threshold (10 blocks) and the RPC check’s local lead limit
(50 blocks). An explicit negative status, `n/a` or a lag of 10 or more blocks
cannot be overridden.

The only sync exception requires explicit approval before cutover. It applies
when `monad-status` is missing or technically inconclusive, the RPC unit is
absent or inactive and the local port refuses connections. Approval is saved for this run. If a source
becomes available, its result takes precedence. An active RPC that fails to
answer cannot be skipped. If both sources remain absent, a previously approved
run finishes with a warning. Without approval it stays pending after cutover.

Final verification checks both live keystores against the files this migration
placed, even when a previous attempt already exported backups. Each export is
checked before it is renamed into place. A mismatch discards it, the run exits
with code 1, and `--resume` retries the export. A completed export is not
repeated. Temporary `.key-backup-*` files left behind by a killed run are
removed at the next export. Operators can edit `node.toml` once the validator
runs here.

The monval uptime figure is a 24 hour window keyed on the public key. It does
not prove that this new server is currently participating. Missing fields or
an inactive result are advisory and do not prevent key backup export.

## Verifying what you run

- Compare `sha256sum /usr/local/bin/monad-failover` against the checksum in the
  README. The build is reproducible: with Go 1.26.12 on linux/amd64, the
  source install in the README yields the same bytes. CI builds
  the release the same way and fails any change where the README checksum and
  the build drift apart, and the release workflow refuses to publish a binary
  whose checksum differs from the tagged README. The actions both workflows
  use are pinned to commit ids. The checkout keeps no credentials, and of the
  commands the release runs only the publish step is given the token that can
  write a release. A tag is released only if its commit is on `main`, and files
  already published for a tag are never replaced.
- Run `monad-failover --dry-run` first. It performs every preflight check
  read-only and changes nothing. It opens this node's own keystores once with
  the `.env` password, to prove that the password works.
- The code is about 7,500 lines under `cmd/` and `internal/`, tests and test
  fixtures aside. The parts that touch secrets, root-owned state and the
  live node are `internal/state`
  (resume record), `internal/place` (checksummed placement), `internal/monad`
  (the key tools and signer), `internal/nodeconf` (`.env`, `node.toml` and the
  key backup format), `internal/safefile` (reading files the `monad` account
  owns), `internal/netinfo`, `internal/foundation` and
  `internal/uptime` and `internal/rpcsync` (the four kinds of network request) and `internal/promote` (the
  flow). `go vet ./...` and `go test ./...` run without root, network or
  systemd.

## Reporting a vulnerability

Report vulnerabilities privately via
[GitHub security advisories](https://github.com/Huginn-Tech/monad-failover-go/security/advisories/new)
rather than public issues. Reports are acknowledged on a best-effort basis, and
key-handling issues are treated as top priority.

## Backup and metadata boundaries

Before a secret file is created, the backup and log directories are checked:
no symlink at any step of the path, every directory owned by root (or by the
user running the tool), and no ancestor writable by group or others. A
root-owned sticky directory such as `/tmp` is accepted as an ancestor, never
as the directory itself. A directory that passes is set to `0700`. Key
exports are written through uniquely named `O_EXCL` temporary files and
renamed into place; no predictable temporary path is ever opened. Earlier
exports are kept under unique `.bak` names, never overwritten. The public-key
listing in `/home/monad` is written through a descriptor of that directory,
opened without following a symbolic link, and renamed into place.

Preparation changes nothing about the live config directory, `.env` or the
key files, not even ownership or mode. Placement sets the three destination
files to the monad account and mode `0600` through the open file descriptor
before the rename, and the same ownership and mode are checked again before
the services are unmasked, on resume as well. The surrounding config
directory keeps whatever owner it had.
