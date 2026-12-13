# Manual migration acceptance for Monad v0.17.0

This is a test protocol. No testnet participation is claimed. Use a dedicated
test identity and two testnet machines. Keep mainnet keys off both machines.
Do not change node versions until the network operator announces the upgrade.

## Scope

The [tagged node](https://github.com/category-labs/monad-bft/blob/v0.17.0/monad-node/src/main.rs#L791-L809)
checks the configured signature against the key, advertised endpoint and sequence.
Use the [tagged signer](https://github.com/category-labs/monad-bft/blob/v0.17.0/monad-peer-discovery/examples/sign-name-record.rs#L136-L183)
with explicit sequence. Supplying --node-config selects the config sequence plus one.
The [persistent self.toml workflow](https://github.com/category-labs/monad-bft/pull/3308)
is a separate upstream change. Do not remove self_name_record_sig for this tag.

## Before the switch

1. Record the tool source revision, binary digest, exact BFT, execution and signer versions,
   network testnet (10143), public keys, beneficiary, name and advertised ports.
   Keep private material, process arguments and environment out of evidence.
2. Follow the [upgrade guide](https://docs.monad.xyz/node-ops/upgrade-instructions/v0.17.0).
   Verify the target as a synced full node. Check how sync will be measured if RPC is
   disabled. Do not open public RPC to make the probe pass.
3. Run go test ./... as an unprivileged user. Exercise docs/reboot-test.md only on a
   separate disposable system with dummy services. Test interruption between key writes,
   after config placement and before restart. Verify no mixed identity starts.
4. Run --dry-run on the target. Exercise combined address and split TCP with and
   without legacy UDP separately. Compare the signed fields with the staged fields.
   Reject mixed ports, unsupported extensions and a conflicting SECP/BLS pair.
   Check that rejection leaves target files and services unchanged.
5. Confirm the target backup is recoverable. Test --resume with a missing backup,
   changed target files, changed detected IP and an advanced snapshot sequence.
   A refusal must precede the first service mutation. Use a fresh plan for corrected inputs.
6. Compare both keys against trusted independent records. Use a sequence above every
   value advertised by this identity. A snapshot can lag. Confirm the source is stopped
   and cannot restart on reboot, orchestration or recovery. Loss of contact is insufficient.
   If this cannot be established, abort. A higher sequence only updates peer discovery.

## Acceptance and recovery

Record UTC times for last source participation, source isolation, confirmation, target
start, first independent peer observation of the new endpoint and sequence, and first
confirmed consensus participation. Check both identities after restart and record missed
rounds or mark them unknown. Local sync and service health alone do not prove participation.
Keep pending sync as an open incident. Verify backup export and access permissions.

If a partial switch fails, keep the source isolated. Follow docs/recovery.md or --resume.
Before any return to the original server, isolate the replacement, verify the original
identity, sign for its endpoint above the latest sequence and repeat the independent
checks. Restoring the target's full-node files alone does not transfer the validator back.

Release only after the testnet evidence, return migration and interruption results have
been reviewed. Publish the matching version and reproducible binary digest together.
