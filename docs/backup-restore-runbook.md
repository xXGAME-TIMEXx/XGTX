# Backup and restore drill runbook

This runbook covers the public indexer database and configuration evidence. Wallet and signing-key backups are deliberately excluded; never copy wallet secrets into an infrastructure backup.

## Required evidence

- UTC drill start and end times;
- source host/service version and Git commit;
- backup filename, byte size, SHA-256, and SQLite integrity result;
- destination must be an isolated temporary directory or non-production host;
- restored latest indexed height and health response;
- operator name and a second reviewer when available;
- deletion/retention outcome for the temporary restored copy.

## Create and verify

1. Confirm sufficient free disk space.
2. Run the repository maintenance command documented in `infrastructure/indexer/DEPLOY.md`.
3. Confirm the backup was created before any public health-probe failure is reported.
4. Verify the SHA-256 and run `PRAGMA integrity_check` against the backup.
5. Copy the backup and its checksum to the isolated restore location using an encrypted administrative channel.

Never include deploy keys, RPC passwords, environment files, wallet files, recovery words, or unredacted logs in the backup evidence.

## Automated isolated restore check

The maintenance command can create a fresh backup and immediately verify an isolated restore copy without replacing production data:

```bash
sudo -u xgtx-indexer python3 /opt/xgtx-indexer/xgtx_indexer_maintenance.py \
  --database /var/lib/xgtx-indexer/index.sqlite3 \
  --backup-dir /var/backups/xgtx-indexer/data \
  --retain 14 \
  --health-url http://127.0.0.1:48400/health \
  --restore-drill-dir /var/backups/xgtx-indexer/restore-drill
```

The JSON result records the source and restored paths, SHA-256, byte size, restored maximum snapshot height, and file mode. Treat the check as failed unless the hashes match, SQLite integrity passes, the snapshot height is a non-negative integer, and the restored copy is mode `0600`.

The command rejects symbolic-link source and destination paths. The backup and restore directories must also be owned and writable only by the indexer service account or its administrator; this check is not a substitute for host filesystem permissions or protection from a malicious privileged local user.

This automated check verifies copy integrity and a representative read-only query. It does not start a second indexer process, prove that the upstream chain is current, authorize production replacement, or replace the independent startup/shutdown drill below. Remove the temporary restored copy after recording approved evidence; do not automate deletion of the source backup.

## Restore drill

1. Stop or isolate the test indexer. Do not replace production data during a drill.
2. Verify the copied checksum again.
3. Restore the database under a new filename owned by the indexer service account.
4. Run SQLite integrity checking before starting the test process.
5. Start the indexer against loopback only and query its health endpoint locally.
6. Confirm the restored height matches the backup evidence. This does not prove that the upstream chain is current.
7. Test one representative read-only query and clean shutdown.
8. Record PASS/FAIL for checksum, integrity, startup, height, query, permissions, and shutdown.

## Retention and failure

Define retention by count and age before automating deletion. Never delete the only known-good backup. A failed checksum, failed integrity check, unexpected owner/permissions, or unexplained height regression makes the drill a failure and must block use of that backup.

Production restore remains an explicit incident action under `docs/incident-response.md`; it is not automatically authorized by a successful drill.
