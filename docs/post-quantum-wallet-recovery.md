# Transparent-PQ wallet recovery and rollback runbook

This runbook is preparatory. HF17 is unscheduled on mainnet, migration is disabled in the public CLI, and
operators must not use these steps to activate the feature on mainnet.

## Before any future migration

1. Stop spending and allow the wallet to finish syncing.
2. Back up the encrypted wallet keys file and record its checksum offline.
3. Record the restore height, primary address, transparent-PQ diagnostic
   address, daemon network, and current legacy/protected balances.
4. Verify the backup offline by opening it without broadcasting.
5. Keep the original backup immutable until migration is independently confirmed.

The ML-DSA private key is part of the encrypted keys file. A seed or watch-only
file that does not contain that key cannot recover a protected output.

## Restore verification

1. Confirm both recorded addresses match.
2. Run the read-only PQ status command.
3. Rescan from the recorded height against a trusted daemon.
4. Confirm legacy, protected, locked, and total balances independently.
5. Do not broadcast if the PQ key is absent, an address differs, or balances
   disagree. Preserve logs and original files for investigation.

## Interrupted migration

A locally signed transaction is not evidence of migration. Only confirmation
on the canonical chain changes ownership.

- If never broadcast, discard it and reopen the original backup.
- If unconfirmed, use normal pool recovery; never create conflicts from
  multiple wallet copies.
- If confirmed, verify every output, including change, has its PQ commitment.
- After a reorg, treat the migration as pending until it reconfirms.

## Rollback boundary

Software can be rolled back while funds remain legacy v2 outputs. Once a
protected v3 output confirms, old software cannot safely spend it. Recovery
requires reviewed HF17-capable software and the encrypted keys file containing
the matching ML-DSA private key.

Consensus activation cannot be rolled back by silently downgrading nodes. Any
emergency network rollback requires a separately reviewed release, coordinated
miner/exchange action, and an explicit chain decision.

## Release evidence still required

- automated encrypted-backup/restore and interrupted-broadcast fixtures;
- reorg, pruning, dishonest-daemon, and offline-signing fixtures;
- signed reproducible build manifest;
- independent cryptographic, privacy, and consensus audit.
