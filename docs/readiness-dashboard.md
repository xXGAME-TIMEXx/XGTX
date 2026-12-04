# XGTX public-beta readiness dashboard

Last repository review: December 4, 2026. This page tracks evidence, not optimism. “Partial” means useful work exists but the acceptance criteria are not fully satisfied.

| Area | State | Evidence | Remaining blocker |
| --- | --- | --- | --- |
| Repository security | Partial | Branch rules, CodeQL, secret scanning, dependency alerts, remediation record | External full-scope audit |
| Windows installation | Candidate | Draft PR #28 and automated Windows/Linux validation | Clean independent Windows test and recovery test |
| Wallet behavior | Partial | Operator tests and independent test runbook | Independent create/restore/send/failure evidence |
| Release provenance | Partial | Source archive evidence, SPDX Python/native-source inventories, clean Ubuntu runtime build with binary SBOM, focused exchange-engine ASan/UBSan gate, GitHub tag attestations | Independent rebuild comparison, broader sanitizer/fuzz coverage, and signed release decision |
| Public indexer | Partial | HTTPS health endpoint, scheduled monitor, maintenance backups, and automated isolated restore verification covering SHA-256 equality, SQLite integrity, private permissions, and restored snapshot height | Recorded operator restore drill, rate-limit evidence, and infrastructure redundancy |
| Explorer | Partial | Live read-only explorer at `https://xxgame-timexx.floot.app/explorer`, verified December 3, 2026 and covered by the scheduled monitor | Independent monitoring and infrastructure redundancy |
| Network resilience | Blocked | One known operator-controlled public peer | Independently operated second node in another provider/region |
| Status page | Partial | Live status page at `https://xxgame-timexx.floot.app/status`, verified December 3, 2026 and covered by the scheduled monitor | Alert ownership and independent monitoring |
| Incident response | Partial | Incident-response and backup/restore runbooks; automated isolated indexer restore verification | Operator rehearsal with recorded evidence and responsible contacts |
| Licensing/compliance | Blocked | Source archive contains inherited notices; inventory template exists | Owner/counsel license and compliance decisions |

## Safe current description

XGTX is public-beta software with limited peers, experimental wallet tooling, no established dollar price, and incomplete independent validation. Do not describe it as audited, decentralized, production-ready, insured, or suitable for custody of real customer funds.

## Open readiness issues

- #6 independently operated second public node
- #7 provenance, native SBOM, signed checksums, and license decision
- #8 independent wallet and recovery validation
- #9 explorer, redundancy, backups, and public status evidence

The authoritative acceptance criteria remain in `docs/project-readiness-checklist.md` and the linked issues.
