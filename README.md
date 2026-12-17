# monad-failover

[![ci](https://github.com/Huginn-Tech/monad-failover-go/actions/workflows/ci.yml/badge.svg)](https://github.com/Huginn-Tech/monad-failover-go/actions/workflows/ci.yml)
[![go](https://img.shields.io/badge/Go-00ADD8?logo=go&logoColor=white)](go.mod)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Moves a Monad validator onto a synced full node, following the official
[node migration](https://docs.monad.xyz/node-ops/node-recovery/node-migration)
procedure. It runs on the target node and works from your validator key
backups, so it also works when the old server is gone.

![monad-failover moving a testnet validator onto a synced full node](docs/testnet-run.svg)

A testnet run. Host name and IP address are replaced, waits are shortened.

| Release | For | Download |
|---|---|---|
| `0.4.7` | Monad 0.16.7, 0.17.0 and 0.17.1 | [v0.4.7](https://github.com/Huginn-Tech/monad-failover-go/releases/tag/v0.4.7) |
| `0.4.2` | Monad 0.16.x | [v0.4.2](https://github.com/Huginn-Tech/monad-failover-go/releases/tag/v0.4.2) |

## Before you start

- **A synced full node** with the standard Monad setup, running for at least
  15 minutes. Right after a start, peers may not accept the validator key
  from that address yet.
- **Your validator's `secp-backup` and `bls-backup`**, the text backups, in
  a directory of their own on that node: root-owned, directory `700`, files
  `600`. Not `/opt/monad/backup`, which holds that node's own keys. They are
  unencrypted secrets.
- **The validator's beneficiary address, `node_name` and public keys**, from
  your own records.
- **The old validator stopped before you confirm the plan, and unable to
  start again.** On the old server:

  ```bash
  systemctl disable --now monad-bft monad-execution monad-rpc
  ```

  Omit `monad-rpc` if it is not installed. If you cannot log in, power the
  server off from the provider's panel and keep it off: at boot it would
  start as the validator again.

## Install

On the target node, as root:

```bash
cd "$(mktemp -d)" &&
curl --proto '=https' -fsSLO https://github.com/Huginn-Tech/monad-failover-go/releases/download/v0.4.7/monad-failover &&
echo "463284a01ca01010d925bdb5bcdd7b90af2e14f9d7f06d9d4a2c909a0c0fdcca  monad-failover" | sha256sum -c - &&
install -m 755 monad-failover /usr/local/bin/monad-failover
```

<details>
<summary>Build from source instead</summary>

With Go 1.26.12 on Linux. It gives the same checksum as the release binary.

```bash
git clone https://github.com/Huginn-Tech/monad-failover-go &&
cd monad-failover-go && git checkout v0.4.7 &&
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o monad-failover ./cmd/monad-failover &&
sha256sum monad-failover &&
install -m 755 monad-failover /usr/local/bin/monad-failover
```

</details>

## Run

```bash
# Check the node and the backup files. Nothing is changed.
monad-failover --dry-run --backup-dir /path/to/validator-backups

# Migrate. Asks for what it needs, shows the plan and waits for your answer.
monad-failover --backup-dir /path/to/validator-backups
```

| Flag | Effect |
|---|---|
| `--dry-run` | Checks only; nothing is changed |
| `--backup-dir PATH` | Directory holding the validator's two backup files |
| `--beneficiary 0xADDRESS` | Beneficiary address. If omitted, the run asks; Enter keeps this node's |
| `--node-name NAME` | `node_name` taken over from the old validator |
| `--seq N` | Name record sequence: higher than any this validator has used |
| `--public-ip IP` | Only when detection fails or is wrong |
| `--resume` | Continue an interrupted run |
| `--version` | Print the tool version |

The tool suggests the next sequence number when the Foundation's validator
data lists your key. If you know this validator has used a higher one, enter a number above
that.

## What the run does

1. **Prepares** without touching the running node: backs up its identity,
   imports the validator keys into a root-only directory and signs the name
   record.
2. **Shows the plan.** Compare the IP, both public keys, sequence, beneficiary
   and node name. Answering no removes the staged keys and config.
3. **Switches.** Stops the services, places the keys and config, starts the
   node as the validator and checks services, peers and sync.

## If the run stops

Run `monad-failover --resume`. It continues from where the run stopped, also
from the middle of the switch. Do not start the services by hand unless the
tool says to.

| Exit code | Meaning |
|---|---|
| `0` | Migration complete, or dry run passed |
| `1` | Stopped, or dry run failed. The last lines say why |
| `2` | The switch is done and the services run, but sync is not confirmed yet. Run `--resume` again in a few minutes. If peers do not answer, waiting does not help: follow [these steps](docs/recovery.md#peers-do-not-answer-after-the-cutover) |

When `--resume` cannot finish, see [docs/recovery.md](docs/recovery.md).
Logs and backups are under `/var/lib/monad-failover/`.

## After the migration

- Check that the validator is participating.
- Copy `secp-backup` and `bls-backup` from `/var/lib/monad-failover/backup/`
  off the server.
- Never run two nodes with the same validator keys simultaneously. If you
  bring the old server back as a full node, use its own keys and `node_name`.
- Keep the RPC and metrics ports closed to the public, and make sure
  [VDP metrics](https://docs.monad.xyz/node-ops/validator-delegation-program)
  reach the Foundation from this server.

## Compatibility

| | Supported |
|---|---|
| `node.toml` endpoint | `self_address = "IP:8000"`, or `self_address = "IP"` with `self_tcp_port = 8000`; `self_auth_port = 8001` |
| Not supported | Custom P2P ports, direct UDP, encrypted TCP, symbolic links in the config path or for `.env`, `node.toml`, `id-secp` and `id-bls` |
| `monad-rpc` | Optional. Stopped for the switch, then left as found |
| Sync check | `monad-status`, or the local RPC on port 8080 compared with public RPCs |

## More

- [SECURITY.md](SECURITY.md): how keys are handled and what the tool touches
- [CHANGELOG.md](CHANGELOG.md): what changed in each version

[MIT licensed](LICENSE).
