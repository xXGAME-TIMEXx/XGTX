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
