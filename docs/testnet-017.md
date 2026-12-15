# Testnet run for Monad v0.17.0: A to B and back

The test run behind `0.4.4`. Steps 1 to 8 were run on testnet on 2026-12-15
with a test validator on Monad v0.17.0, using the release candidates. Step 9
was run in test VMs with stand-ins for the Monad tools. The
[result](#result) table has the outcome of each.

Two testnet servers and one **test** validator identity. Keep mainnet keys
off both servers.

- **A**: the validator today.
- **B**: a synced full node, the target.

Why signing is still part of this: at tag v0.17.0 the node compares
`self_name_record_sig` with the record it rebuilds from `node.toml`
([main.rs](https://github.com/category-labs/monad-bft/blob/v0.17.0/monad-node/src/main.rs#L791-L809)),
and automatic signing ([PR 3308](https://github.com/category-labs/monad-bft/pull/3308))
is not in that tag.

## 1. Record what is being tested

On both servers:

```bash
monad-failover --version
sha256sum /usr/local/bin/monad-failover        # must equal the README checksum
dpkg -l monad monad-services | tail -2
grep -E '^(network_name|chain_id)' /home/monad/monad-bft/config/node.toml
grep -A6 '^\[peer_discovery\]' /home/monad/monad-bft/config/node.toml | grep -v name_record_sig
```

Note the validator's SECP and BLS public keys, beneficiary and `node_name`
from your own records, and its current sequence:

```bash
curl -s https://bucket.monadinfra.com/validator-data/testnet.json |
  python3 -c 'import json,sys; [print(v["name"], v.get("peer")) for v in json.load(sys.stdin)["validators"] if v["secp"]=="<SECP>"]'
```

## 2. Prepare B

- Monad 0.17.0 per the [upgrade guide](https://docs.monad.xyz/node-ops/upgrade-instructions/v0.17.0); UDP 8001 open.
- Use `monad-status` or a local RPC for the verified run. Keep RPC private.
  When neither is available, a dry run warns. An operator-approved skip
  must be recorded separately and cannot establish sync for this test.
- The validator's `secp-backup` and `bls-backup` in a private directory
  (`700`, files `600`), not `/opt/monad/backup`.

## 3. Dry run

```bash
monad-failover --dry-run --backup-dir /path/to/validator-backups; echo "exit $?"
```

Pass: `Preflight passed`, exit 0, and these lines: `in-sync (block
difference: N)`, `unit files can be masked`, both backups `(valid IKM
format)`. A refusal names the file or unit and the command to run.

## 4. Prepare, inspect, reject

```bash
monad-failover --backup-dir /path/to/validator-backups
```

Answer the prompts and stop at `Confirm this plan and proceed with cutover?`.
In a second shell, compare the plan with what was staged:

```bash
grep -A6 '^\[peer_discovery\]' /var/lib/monad-failover/staging/node.toml.new | grep -v name_record_sig
```

Check in the plan: both public keys, the `snapshot` row (name and last
published sequence), `seq_num`, `beneficiary`, `node_name`, `public ip`, and
the `node.toml` row against the staged `self_address` / `self_tcp_port`.

Answer `n`. Pass: `Plan rejected — nothing was changed.`, exit 1, and:

```bash
systemctl is-active monad-bft monad-execution            # still active
ls /var/lib/monad-failover/staging /var/lib/monad-failover/state 2>&1   # staging empty, no state
```

## 5. Interrupt before the switch

Run again to the plan prompt and press Ctrl-C. Pass: `Interrupted`, the
terminal echoes again, and `monad-failover --resume` shows the same plan
without asking for the inputs. Leave it at the prompt for step 6.

## 6. Switch A to B

On A, record the UTC time. Omit `monad-rpc` if it is not installed.

```bash
systemctl disable --now monad-bft monad-execution monad-rpc
systemctl is-active monad-bft monad-execution; systemctl is-enabled monad-bft monad-execution
```

Pass on A: `inactive` and `disabled`. Then answer `y` on B.

Pass on B, in this order: `Services masked for the swap`, `Services
stopped`, `SECP key placed`, `BLS key placed`, `node.toml placed`, `Live
identity matches what was placed`, `Services started`, `All required
services active`, `Node is in-sync`, `Key backups exported`, `VALIDATOR
PROMOTION COMPLETE`, exit 0.

Exit 2 with `CUTOVER COMPLETE — VERIFICATION PENDING` is also a pass for the
switch; run `monad-failover --resume` until it ends with exit 0.

## 7. Evidence that B is the validator

```bash
journalctl -u monad-bft --since "-5 min" | tail -20
systemctl is-active monad-bft monad-execution
```

And from outside: the step 1 snapshot command now shows B's address and the
new sequence (the data refreshes about every five minutes), and the
validator proposes and votes again on [gmonads](https://gmonads.com). Note
the UTC times of: A stopped, plan confirmed, services started on B, new
record visible, first participation. Local sync and active units alone do
not prove participation.

Copy `/var/lib/monad-failover/backup/secp-backup` and `bls-backup` off B.

## 8. Back from B to A

The official [restoration procedure](https://docs.monad.xyz/node-ops/node-recovery/node-migration#restoring-the-original-validator)
applies: A returns as the target of a second migration.

1. Make A a synced full node again with **its own** keys and `node_name`
   (new keys, soft or hard reset, sync). It must not start with the
   validator keys. Then let it run for at least 15 minutes without a
   restart before step 3: a node moved to the validator key minutes after
   it started is not answered by its peers.
2. Put the validator backups in a private directory on A, and install the
   same `monad-failover` binary.
3. Repeat steps 3 to 7 with the roles swapped: dry run on A, stop B with
   `systemctl disable --now`, run on A with a sequence above the one B
   published.
4. Return B to a full node: follow "Restoring this target to its previous
   full-node identity" in [recovery.md](recovery.md) with B's
   `failover-*` directory, and check B has its own `node_name` again.

## 9. Interruption during the switch

Only on a disposable server, never on the test validator's only copy:
[reboot-test.md](reboot-test.md) covers a kill and reboot between the key
placements. To see that finishing does not depend on outside services, run
the resume in that test with the snapshot unreachable:

```bash
FOUNDATION_DATA_BASE=https://127.0.0.1:9 monad-failover --resume
```

Pass: the override is announced, the swap finishes, the services start.

## Result

| Check | Pass | 2026-12-15 |
|---|---|---|
| Dry run on both servers | exit 0 | passed |
| Plan matches the staged config and your records | yes | passed |
| Rejecting the plan leaves the node untouched | yes | passed |
| A to B: services up as validator, in sync | exit 0 | passed with `rc.1`, no block missed |
| New record visible in the validator data, participation resumed | time noted | passed, visible within a few minutes |
| B to A with a higher sequence | exit 0 | passed with `rc.2`, voting within a minute |
| B back to a full node with its own name | yes | passed |
| Kill and reboot mid-switch, then `--resume` | finishes | passed with `rc.2` in a test VM |
| Sudden power loss mid-switch, then `--resume` | finishes | failed with `rc.2`, passed with the `0.4.4` fix, both in a test VM |

The first return to A, with `rc.1`, ended with exit code 2 and the node did
not rejoin: A had been started as a full node four minutes earlier and its
peers did not answer the validator key. The validator went back to B by
hand. `rc.2` warns about a recent start, and the return passed once A had
run for over 15 minutes.

After a sudden power loss `rc.2` kept the services masked but could not
finish: the staged keys came back empty. `0.4.4` writes them through to
disk before the switch begins. The power loss was a virtual machine cut off
mid-switch; real disks and controllers were not measured.
