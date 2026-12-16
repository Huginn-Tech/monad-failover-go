# Recovering an interrupted migration

Start with `monad-failover --resume`. It verifies the saved files, finishes an
interrupted swap and retries service checks and any unfinished backup export. Do not manually
start services while the tool reports mismatched keys or config.

## First: where did the run stop?

What is safe depends on whether the validator has run on this server yet.
Check service status and the journal as well as the state file. The file
alone cannot tell you whether a service started. If in doubt, keep the old
validator isolated and treat the target as having run.

```bash
systemctl status monad-bft monad-execution
journalctl -u monad-bft -u monad-execution -e
grep -E '^(last_step|cutover_started|swap_done)=' /var/lib/monad-failover/state
```

A finished run removes the state file. A missing file therefore says nothing
by itself: if the services are running with the validator keys, the run
completed and the last row applies.

| State | Meaning | Ways forward |
|---|---|---|
| state file present, no `cutover_started=1` | Nothing on this node has changed | `--resume`, or run again without `--resume` for a fresh plan. The old validator can run again as it was |
| `cutover_started=1`, no `swap_done=1` | Masking or stopping may have failed, or files may be partly replaced | Use `--resume`. Restore only if you have verified that the validator never ran here. |
| `swap_done=1`, `last_step=6` | The files are in place. Services may already be unmasked or running. | Check the units, then use `--resume`. Declining startup leaves existing services as they are. |
| `last_step=7` or the services ran | **The validator has run on this server** | `--resume` only. Do not restore the full-node backup below: that takes the validator down, and the old server can only take over again with a newly signed record of a higher sequence |

## Common cases

- IP detection failed before signing: answer the prompt, or use
  `monad-failover --resume --public-ip <target-IPv4>`. After signing, the
  address is fixed in the record. If detection reports a different address
  before cutover, the tool discards the plan. Start a new run without
  `--resume` and use `--public-ip <target-IPv4>` if detection is wrong.
- Services failed: inspect the named unit with `journalctl -xeu <unit>`, fix
  the failure and follow the printed start/resume commands. A unit you masked
  before the run is not automatically unmasked. Consensus and execution are
  required; an intentionally masked RPC unit can stay masked.
- For pending sync (exit code 2), let the node catch up. If no source is
  available, install `monad-status` or make the local RPC available. Run
  `--resume` to recheck. Keep RPC closed to the public.
- Backup export failed: preserve the validator backup files you supplied and
  the timestamped `.bak` copies. Fix the reported cause, then run `--resume`.
- The state file is refused or cannot be read: look at the units and the
  journal, and compare the live keys and `node.toml` with the backup. If they
  are the same and the validator never ran here, move the state file aside
  and start a fresh run. Otherwise keep it and treat the node as in the last
  row above.
- The config directory was replaced or cannot be opened: the message names
  the part of `/home/monad/monad-bft/config` that is a symbolic link or not
  a directory, or says the path no longer leads to the directory the run
  wrote to. The run has unmasked and started nothing; do not start the
  services. Make every part of that path a real directory again, and put
  the directory back if it was moved aside. It must hold `id-secp`, `id-bls`
  and `node.toml`: without `swap_done=1` each is this node's own file as in
  the backup or already the validator's, with it all three are the
  validator's. Then run `monad-failover --resume`, which checks them against
  what it recorded before anything is started.

Logs are in `/var/lib/monad-failover/logs/`. The current run's state is
`/var/lib/monad-failover/state`. Read it as text, never source it as shell code.

## Peers do not answer after the cutover

The run ends with exit code 2 and `Peers are not answering this node`. The
services run, but no peer answers the node's discovery pings: it does not
sync and the validator does not participate.

This happens when the validator key is placed on a node that started only
minutes earlier. Peers still tie the address to the key the node started
with and do not answer another key there until they have dropped that entry.
The node then gives up on every peer and writes an empty `peers.toml`, so
restarting it does not help by itself.

On this server, as root. The validator stays down while you wait:

```bash
backup=/var/lib/monad-failover/backup/failover-YYYYMMDD-HHMMSS-NNNNNNNNNN   # the one this run printed
systemctl stop monad-bft monad-execution monad-rpc
# wait until ten minutes have passed since the services were stopped for the swap
runuser -u monad -- sh -c 'cat > /home/monad/monad-bft/config/peers.toml' < "$backup/peers.toml"
systemctl start monad-bft monad-execution monad-rpc
monad-failover --resume
```

Omit `monad-rpc` if it is not installed. Ten minutes was enough on testnet;
it is each peer's own setting, not a protocol constant. If peers still do
not answer, repeat with a longer wait.

If the old server is intact and waiting is not acceptable, the validator can
go back there instead: stop the services here with `systemctl disable --now`
first, then start the old server with a newly signed record of a higher
sequence than this run published.

## Restoring this target to its previous full-node identity

This is a manual alternative when resume cannot finish and the validator has
not run on this server (see the table above). It replaces the target's
validator identity with the full-node identity saved before cutover. It does
**not** return the validator role to the old server, undo a published sequence,
or guarantee the restored node immediately syncs.

Use the specific `failover-<timestamp>-<id>` directory printed by the interrupted
run, not the top-level directory containing `secp-backup` and `bls-backup`.
The expected files are `node.toml`, `id-secp` and `id-bls`. You also need the
target's original `KEYSTORE_PASSWORD` in `/home/monad/.env`; the tool does not
back up that password.

Run these steps as root on the target using a Bash shell. Stop if any command
fails. These are the default installation paths; review any custom paths first.

1. Make sure no failover process is running. Hold its lock in this shell for
   the entire recovery, and record the pre-existing masks before changing them:

   ```bash
   exec 9>/var/lib/monad-failover/.lock
   flock -n 9
   grep -E '^(backup_dir|premasked_units|mask_observed|rpc_inactive|rpc_absent)=' /var/lib/monad-failover/state
   ```

   If state is absent or untrusted, use the run log and your own service records.
   Do not guess which masks belonged to the operator.

2. Set `backup` to the exact directory for this run and check that all three
   files are present, regular files and not symlinks. Confirm that these are
   the original full-node backups before replacing anything:

   ```bash
   ls -d /var/lib/monad-failover/backup/failover-*
   backup=/var/lib/monad-failover/backup/failover-YYYYMMDD-HHMMSS-NNNNNNNNNN   # the one this run printed
   config=/home/monad/monad-bft/config
   for file in node.toml id-secp id-bls; do
     test -f "$backup/$file" && test ! -L "$backup/$file" || break
     stat -c '%U %a %n' "$backup/$file"
   done
   ```

   All three must appear. Review `node.toml` locally, including the full-node
   name and settings. Do not paste key contents into support messages.

3. Mask and stop the installed services. Omit `monad-rpc` if absent.
   Confirm all installed units are masked and none is active.

   ```bash
   systemctl mask monad-bft monad-execution monad-rpc
   systemctl stop monad-bft monad-execution monad-rpc
   systemctl is-enabled monad-bft monad-execution monad-rpc
   systemctl is-active monad-bft monad-execution monad-rpc
   ```

   An inactive result has a nonzero exit code. Do not copy files if any unit is
   still active or masking failed. Keep them masked across any interruption.

4. Restore the complete set, then compare every file before starting services:

   ```bash
   for f in id-secp id-bls node.toml; do
     runuser -u monad -- sh -c 'umask 077; cat > "$1"' sh "$config/$f" < "$backup/$f" || break
   done &&
   cmp "$backup/id-secp" "$config/id-secp" &&
   cmp "$backup/id-bls" "$config/id-bls" &&
   cmp "$backup/node.toml" "$config/node.toml"
   ```

   If the config directory is root-owned (the stricter setup in
   [SECURITY.md](../SECURITY.md)), use
   `install -o monad -g monad -m 600 "$backup/id-secp" "$config/id-secp"`
   for each of the three files instead.

   If `pubkey-secp-bls` was backed up, restore that public-key listing to
   `/home/monad/pubkey-secp-bls` as well. If any copy or comparison fails, leave
   services masked and repeat the complete restore after fixing the cause.

5. Only after the complete set is verified, archive the old state outside the
   active state path. Do not resume the abandoned validator migration:

   ```bash
   archive=$(mktemp -d /var/lib/monad-failover/restored-XXXXXXXX)
   if test -f /var/lib/monad-failover/state; then
     mv /var/lib/monad-failover/state "$archive/state"
   fi
   if test -d /var/lib/monad-failover/staging; then
     mv /var/lib/monad-failover/staging "$archive/staging"
   fi
   ```

6. Unmask and start only the units that were not masked before migration.
   For example, if RPC was already masked but the other two were not:

   ```bash
   systemctl unmask monad-bft monad-execution &&
   systemctl start monad-bft monad-execution
   systemctl status monad-bft monad-execution
   if command -v monad-status >/dev/null; then monad-status; fi
   ```

   If RPC was installed and unmasked, include `monad-rpc` in the unmask command.
   Start it only if previously running. A saved `rpc_inactive=1` means
   it was stopped. Preserve operator masks. Check logs and full-node sync, then release the lock with
   `exec 9>&-`. Retain the archived state and backup until recovery is verified.

To return the validator role to another server, follow a new migration with a
higher sequence. Stop the current validator before confirming that cutover. See
[Monad's restoration procedure](https://docs.monad.xyz/node-ops/node-recovery/node-migration#restoring-the-original-validator).

This manual restore guide is reviewed against the backup and state layout; it
is not covered by the automated tests.
