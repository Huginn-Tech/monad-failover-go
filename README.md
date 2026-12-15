# monad-failover

[![ci](https://github.com/Huginn-Tech/monad-failover-go/actions/workflows/ci.yml/badge.svg)](https://github.com/Huginn-Tech/monad-failover-go/actions/workflows/ci.yml)
[![go](https://img.shields.io/badge/Go-00ADD8?logo=go&logoColor=white)](go.mod)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Moves a Monad validator onto a synced full node, following the official
[node migration](https://docs.monad.xyz/node-ops/node-recovery/node-migration)
procedure. Use it for a planned move or when the old server is gone. It runs
on the target node and needs only your validator key backups, not the old
server.

![monad-failover moving a testnet validator onto a synced full node](docs/testnet-run.svg)

A testnet run of `0.4.4-rc.2` on Monad 0.17.0, replayed from its output. The
host name and IP address are replaced; the waits are shortened.

| Release | For | Download |
|---|---|---|
| `0.4.6` | Monad 0.16.7 and 0.17.0 | [v0.4.6](https://github.com/Huginn-Tech/monad-failover-go/releases/tag/v0.4.6) |
| `0.4.5` | Monad 0.16.7 and 0.17.0 | [v0.4.5](https://github.com/Huginn-Tech/monad-failover-go/releases/tag/v0.4.5) |
| `0.4.4` | Monad 0.16.7 and 0.17.0 | [v0.4.4](https://github.com/Huginn-Tech/monad-failover-go/releases/tag/v0.4.4) |
| `0.4.2` | Monad 0.16.x | [v0.4.2](https://github.com/Huginn-Tech/monad-failover-go/releases/tag/v0.4.2) |

All versions are on the [releases page](https://github.com/Huginn-Tech/monad-failover-go/releases).
`0.4.4` moved a testnet validator to a second server and back on Monad
0.17.0; `0.4.6` is that version with security hardening and has not itself
moved a validator. Mainnet uses the same procedure and the same tool; no
version has yet moved a mainnet validator.

## Before you start

- **A synced full node** with the standard Monad setup and `KEYSTORE_PASSWORD`
  set in `/home/monad/.env`.
- **No symbolic links in the node's paths.** `/home/monad/monad-bft/config`
  must be reached without a symbolic link, and `/home/monad/.env` must be a
  regular file. If the link is `/home/monad` or above it, set `MONAD_HOME`
  to the real path.
- **That node running for at least 15 minutes since its last start.** Peers
  remember for a few minutes which key answered from an address and do not
  answer another key there. The dry run and the plan warn when `monad-bft`
  started more recently; in an emergency you decide.
- **Your validator's `secp-backup` and `bls-backup`**: the text backups that
  hold the secret IKM, not the encrypted `id-secp` / `id-bls` keystores. Put
  them in a private directory of their own on the target (root-owned,
  directory `700`, files `600`), not in `/opt/monad/backup`, which holds
  this node's own backups. They are unencrypted secrets; keep copies off the
  server.
- **The validator's beneficiary address, `node_name` and both public keys**,
  to compare against the plan the tool shows.
- **The old validator stopped, and unable to start again.** On the old server:

  ```bash
  systemctl disable --now monad-bft monad-execution monad-rpc
  ```

  Omit `monad-rpc` if it is not installed. A server you cannot reach is not
  proof that it is stopped.

## Install

On the target node, as root. The checksum is verified before the binary is
installed. The download goes to a new directory only root can write to:

```bash
cd "$(mktemp -d)" &&
curl --proto '=https' -fsSLO https://github.com/Huginn-Tech/monad-failover-go/releases/download/v0.4.6/monad-failover &&
echo "38a66219ad660cc28907016a229e717ac22eb7f55c3cfc2874c1ffaf478046f8  monad-failover" | sha256sum -c - &&
install -m 755 monad-failover /usr/local/bin/monad-failover
```

<details>
<summary>Build from source instead</summary>

With Go 1.26.12 on Linux. The build is reproducible: it gives the same
checksum as the release binary.

```bash
git clone https://github.com/Huginn-Tech/monad-failover-go &&
cd monad-failover-go && git checkout v0.4.6 &&
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o monad-failover ./cmd/monad-failover &&
sha256sum monad-failover &&
install -m 755 monad-failover /usr/local/bin/monad-failover
```

</details>

## Run

```bash
# 1. Check the node and the backup files. Nothing is changed.
monad-failover --dry-run --backup-dir /path/to/validator-backups

# 2. Migrate. Asks for the backup directory, beneficiary, node name and
#    sequence number, then shows the plan and waits for your answer.
monad-failover
```

You can provide the migration details up front. The tool still asks you to confirm the plan.

```bash
monad-failover --backup-dir /path/to/validator-backups \
  --beneficiary 0xADDRESS --node-name NAME --seq N
```

| Flag | Effect |
|---|---|
| `--dry-run` | Checks only; nothing is changed. Opens this node's own keystores once with the `.env` password, to prove it works |
| `--backup-dir PATH` | Directory holding the validator's two backup files. Asked for if omitted |
| `--beneficiary 0xADDRESS` | Beneficiary address. Blank keeps the one already in this node's config |
| `--node-name NAME` | `node_name` taken over from the old validator |
| `--seq N` | Name record sequence: higher than any this validator has used |
| `--public-ip IP` | Only when detection fails or is wrong: the IPv4 peers reach this node at |
| `--resume` | Continue an interrupted run |
| `--version` | Print the tool version |

**The sequence number.** The tool reads the last published sequence for your
keys from the Foundation's validator data and suggests the next one. Use a
number higher than every sequence this validator has used, even if that is
above the suggestion. If the data cannot be read, enter the number yourself.

### Sync check

The tool accepts `monad-status` reporting `in-sync` with a block difference
from −50 through 9. An explicit negative status, `n/a` or a difference of
10 or more blocks stops promotion. If the script is missing, fails to run,
times out or returns an implausibly negative or incomplete reading, the tool
checks the local RPC against public references.

A dry run warns when that fallback finds both an inactive or absent
`monad-rpc` unit and a local port that refuses connections.
Only then does a migration ask whether to continue without checking sync.
The tool asks once. Pressing Enter or ending input stops the run. A node
that is behind misses rounds until it catches up.

The plan shows your choice. Each `--resume` checks for a source again and
uses it if available. There is no override for an unresponsive running RPC,
a wrong network, a stalled head or a node behind the network. After the
switch there is no new sync prompt.

## What the run does

1. **Prepares, without touching the running node.** Backs up this node's own
   identity, imports the validator keys into a root-only staging directory,
   writes the validator settings to a copy of `node.toml` and signs the name
   record.
2. **Shows the plan for confirmation.** Host, public IP, both public keys, what
   the Foundation lists for them, sequence, beneficiary and node name, each
   with where it came from. Answering no removes everything it prepared.
3. **Switches.** Stops the services, saves the node's peer list, places the
   keys and config, checks them and starts the services as the validator.
   Then it checks service health, whether peers answer, and sync, and writes
   fresh key backups.

## If the run stops

Run `monad-failover --resume`. It continues from where the run stopped,
including from the middle of the switch. Do not start a second migration over
an unfinished one, and do not start the services by hand unless the tool says
to.

| Exit code | Meaning |
|---|---|
| `0` | Migration complete. Sync was verified or explicitly skipped with a warning. Check participation independently. |
| `1` | Stopped. The last lines say why and give the next command |
| `2` | The switch is done and the services run, but sync is not confirmed yet. Run `--resume` again later. If the last lines say peers are not answering, follow [docs/recovery.md](docs/recovery.md#peers-do-not-answer-after-the-cutover) first |

Logs are in `/var/lib/monad-failover/logs/`. This node's previous identity is
saved under `/var/lib/monad-failover/backup/failover-<time>-<id>/`.
[docs/recovery.md](docs/recovery.md) covers what to do when `--resume` cannot
finish.

## After the migration

- Copy `/var/lib/monad-failover/backup/secp-backup` and `bls-backup` off the
  server. They are unencrypted secrets.
- Never run two nodes with the same validator keys simultaneously. If you
  bring the old server back as a full node, use its own keys and `node_name`.
  To move the validator back, follow the official
  [restoration procedure](https://docs.monad.xyz/node-ops/node-recovery/node-migration#restoring-the-original-validator).
- Add any dedicated full node settings from the old validator's `node.toml`
  to this node, and give downstream peers the new name record.
- Keep RPC and metrics ports (8080, 8081, 9143 and the like) closed to the
  public, and make sure [VDP metrics](https://docs.monad.xyz/node-ops/validator-delegation-program)
  reach the Foundation from this server.

## Compatibility

| | Supported |
|---|---|
| Monad | 0.16.7 and 0.17.0. The name record is still signed by hand in both |
| `node.toml` endpoint | `self_address = "IP:8000"`, or `self_address = "IP"` with `self_tcp_port = 8000`; `self_auth_port = 8001` |
| Not supported | Custom P2P ports, direct UDP, encrypted TCP, key files that are symlinks |
| `monad-rpc` | Optional. Left as found: not installed, masked or stopped stays that way |
| Sync check | `monad-status` with local RPC fallback on port 8080. See [Sync check](#sync-check) for the manual exception |

A validator the Foundation lists with a different BLS key than the one in
your backup stops the preparation: the two backup files almost certainly
belong to different validators.

The binary is static. It calls `systemctl`, `journalctl`, `monad-keystore`,
`monad-sign-name-record`, `clear` and, when installed, `monad-status`.

## More

- [SECURITY.md](SECURITY.md): how keys are handled, what is written where,
  and every outside request the tool makes.
- [CHANGELOG.md](CHANGELOG.md): what changed in each version.
- [docs/testnet-017.md](docs/testnet-017.md): the testnet run of `0.4.4`,
  step by step, with the result of each.

To remove the tool: `rm -- /usr/local/bin/monad-failover`. Everything it wrote
is under `/var/lib/monad-failover/`; copy the key backups off the server
before removing that directory.

[MIT licensed](LICENSE).
