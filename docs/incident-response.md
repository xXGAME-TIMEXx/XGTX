# XGTX incident-response runbook

XGTX is public-beta software. This runbook covers the public node, indexer,
explorer, release pipeline, and wallet-facing services. It does not replace an
independent security audit, legal advice, or a staffed operations team.

## Priorities

1. Protect wallet secrets, signing material, deployment credentials, and users.
2. Prevent further unauthorized changes or misleading public information.
3. Preserve evidence before modifying affected systems.
4. Restore a known-good, independently verified state.
5. Communicate confirmed facts without exposing secrets or exploit details.

## Severity

| Level | Examples | Initial action |
| --- | --- | --- |
| SEV-1 | Suspected key compromise, unauthorized asset movement, consensus failure, malicious release | Stop releases and deployments; isolate affected credentials and services immediately |
| SEV-2 | Public node/explorer outage, corrupted indexer, serious denial of service, failed restore | Disable the affected public route if it is misleading; preserve logs and begin recovery |
| SEV-3 | Degraded metrics, delayed indexing, non-security UI/API defect | Record, investigate, and schedule a tested fix |

## Detection and declaration

The scheduled public-health workflow checks the indexer health endpoint, the project site, the live XGTX status page, and the live read-only asset explorer every 30 minutes. Page checks require expected XGTX content rather than accepting an arbitrary HTTP 200 response.

Automated GitHub health checks are supporting evidence, not proof of root cause.
Confirm an alert from a second network or trusted system before declaring a
public outage when possible. Record:

- UTC detection and confirmation times;
- affected URLs, services, versions, commits, and hosts;
- observed symptoms and exact error messages;
- who declared the incident;
- actions taken and their timestamps.

Never paste private keys, recovery phrases, RPC credentials, deploy keys, tokens,
or unredacted user data into issues, chats, logs, or screenshots.

## Containment

For a suspected security incident:

- stop release publication and production deployment workflows;
- do not rotate or delete evidence until required logs and hashes are preserved;
- revoke only credentials believed exposed, then issue replacements through a
  separate trusted channel;
- place affected public endpoints into an explicit maintenance state instead of
  serving stale or fabricated data;
- never attempt a chain rollback, wallet migration, or fund movement without a
  reviewed incident plan and independent verification.

If asset safety may be affected, instruct users not to transact. Do not promise
that funds are safe until the relevant chain, wallet, and release evidence has
been checked.

## Evidence collection

Collect read-only evidence first:

- service state and version;
- deployed binary SHA-256;
- relevant system journal window;
- Git commit, workflow run, artifact, SBOM, and release-evidence identifiers;
- indexer database backup name, SHA-256, integrity result, and latest height;
- public endpoint responses and timestamps.

Encrypt sensitive diagnostic bundles for an approved recipient. Keep an
unaltered copy and record who handled it.

## Recovery

1. Identify the last known-good commit, release artifact, database backup, and
   host configuration.
2. Verify hashes and release evidence before installation.
3. Restore into an isolated location first.
4. Run integrity, wallet/recovery, API, and synchronization checks.
5. Obtain a second-person review for SEV-1 or any change affecting funds,
   consensus, wallet recovery, or signing keys.
6. Restore public traffic gradually and monitor errors, height, peers, and
   service restarts.
7. Keep rollback material until the recovery has remained stable.

The indexer restore drill is documented in
`infrastructure/indexer/DEPLOY.md`. A successful integrity check alone does not
prove that the database is current or that the upstream chain is correct.

## Communication

Publish only confirmed information:

- what is affected;
- when it started;
- what users should or should not do;
- whether funds, keys, consensus, or only public data may be affected;
- the next update time.

Use “investigating” when impact is unknown. Correct inaccurate updates openly.
Do not disclose exploitable details before remediation.

## Closure and review

Close an incident only after service verification, credential review, evidence
retention, and user guidance are complete. Within seven days when practical,
write a blameless review covering timeline, root cause, impact, detection gaps,
recovery evidence, and assigned corrective actions. Track each corrective
action to completion in GitHub.
