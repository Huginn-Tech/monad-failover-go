# Security

`monad-failover` runs as root on a Monad full node and handles validator keys.
This page says what it touches and where its limits are.

## What it touches

- **Reads** this node's config and keystores, your `secp-backup` /
  `bls-backup`, and `KEYSTORE_PASSWORD` from `/home/monad/.env`, without
  executing the file.
- **Writes** to `/home/monad/monad-bft/config`, `/home/monad/pubkey-secp-bls`
  and its own root-only directory, `/var/lib/monad-failover`.
- **Manages** the `monad-bft`, `monad-execution` and `monad-rpc` units, no
  others.
- **Runs** `systemctl`, `journalctl`, `monad-keystore`,
  `monad-sign-name-record` and `monad-status`, never through a shell and only
  from directories no other account can write to. `monad-status` runs as the
  `monad` user, because it executes that user's `.env`.
- **Connects** to:
  - `ifconfig.me`, `api.ipify.org` and `icanhazip.com` for the public IP;
    those that answer must agree
  - `bucket.monadinfra.com` for the Foundation's validator data
  - the Foundation's public RPCs, only when `monad-status` gives no usable
    answer
  - `validator-api.huginn.tech` (testnet:
    `validator-api-testnet.huginn.tech`), run by Huginn, for the uptime of your public
    key after the switch

There is no telemetry. Secret keys and passwords are never sent anywhere or written
to the log.

## Secrets

- `secp-backup` and `bls-backup` are **unencrypted**, both yours and the
  copies the tool exports. Whoever has them has the validator. Keep copies in
  an encrypted place off the server.
- `monad-keystore` takes the password and the IKM as command-line arguments,
  `monad-sign-name-record` the password. While they run, local users and software that records process arguments can
  see them. This comes from the Monad CLI. Mounting `/proc` with `hidepid=2`
  hides them from other users.
- In its own memory the tool zeroes its buffers after use, disables core dumps
  and tries to lock its memory. This is best effort: copies passed to the Monad
  tools are not zeroed, nor is anything when a signal ends the run, and root
  can always read them.

## The switch

- Nothing on the live node changes before you confirm the plan.
- The plan covers exact file contents by checksum. A staged file that changes
  afterwards is refused.
- The services are stopped and masked before the files are replaced and
  unmasked only when all three are in place and checked, so a reboot in
  between cannot start a half-switched node.
- Files are placed through one open handle on the config directory, following
  no symbolic link, so the `monad` account cannot redirect a write by root.
- Progress is saved in a root-only state file. `--resume` continues from it,
  and a fresh run is refused while another is active or a switch is
  unfinished.

The `monad` account owns the config directory and its files and can change
them after the last check. A root-owned directory, with read and execute for
`monad`, only stops it from replacing files.

## Verifying what you run

The build is reproducible: building the tag with the Go version in the README
gives the checksum in the README. The code uses only the Go standard library.
The parts that handle keys and replace files are `internal/monad`,
`internal/nodeconf`, `internal/place` and `internal/promote`.

## Reporting a vulnerability

Privately, through
[GitHub security advisories](https://github.com/Huginn-Tech/monad-failover-go/security/advisories/new).
