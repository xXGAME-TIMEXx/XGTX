# Project readiness checklist

This checklist defines minimum evidence before XGTX is described as ready for real customer funds. Completing an item requires recorded evidence; checking a box without evidence is not sufficient.

## Network resilience

- [ ] At least two independently operated public or seed nodes are online across different providers or regions.
- [ ] Public nodes show healthy peer connectivity over an observation window.
- [ ] Peer-loss, block-stall, disk, memory, certificate, and service-health alerts are active.
- [ ] A documented bootstrap and peer-discovery process works from a clean host.
- [ ] Reorganization, partition, replay, and restart behavior has been tested and recorded.

## Wallet and custody

- [ ] Native wallet creation, restore, balance, history, send, fee display, confirmation, and broadcast work in a supported release.
- [ ] Mobile signing uses an audited on-device or explicit deep-link protocol; seed phrases and private keys never reach the public app backend.
- [ ] Treasury and founder keys use documented offline or multisignature custody with tested recovery.
- [ ] Backup and recovery drills have been completed without exposing secrets.
- [ ] Destructive and irreversible actions require clear user confirmation.

## Exchange and market data

- [ ] Quotes are authoritative, time-bounded, and include slippage and all fees.
- [ ] Transaction construction and broadcast APIs are authenticated, rate-limited, monitored, and independently reviewed.
- [ ] Pool, asset, supply, holder, volume, price, and chain-wide metrics are labeled by their actual scope.
- [ ] External cryptocurrencies are clearly separated from native XGTX assets and handled only by approved providers.
- [ ] Trading remains disabled when signing, quotes, liquidity, peer connectivity, or required confirmations are unavailable.

## Releases and source

- [ ] One canonical source commit maps to each release.
- [ ] CI passes on the exact release commit.
- [ ] Release artifacts include signed checksums, provenance, an SBOM, and matching documentation.
- [ ] Clean reproducible-build instructions have been independently exercised.
- [ ] Dependency, secret, and artifact scanning is enabled.
- [ ] The supported platforms and limitations are explicit.
- [ ] A top-level license is selected and reviewed by the owner or counsel.

## Public infrastructure

- [x] Explorer and indexer are available through stable HTTPS URLs.
- [ ] Indexer, explorer, and public API have redundancy, backups, rate limits, and restore tests.
- [x] A public status page and incident-response process exist.
- [ ] Logs and metrics avoid secrets and personal data.
- [ ] Database backup retention and restoration are tested.

Automated isolated indexer restore verification now checks backup hash equality, SQLite integrity, private file permissions, and restored snapshot height without modifying the live database. The production operator drill, retention evidence, rate-limit evidence, and infrastructure redundancy remain incomplete, so the broader criteria above stay unchecked.

## App and operations

- [ ] Admin accounts require multifactor authentication.
- [ ] Support requests generate monitored notifications without exposing secrets.
- [ ] Abuse controls, accessibility checks, and end-to-end account tests pass.
- [ ] Privacy, terms, disclosures, support, and account-deletion URLs are public and accurate.
- [ ] Store developer identity, support contact, data-safety declarations, and review credentials are complete.
- [ ] Error monitoring and provider fallback behavior are tested.

## Independent review and launch

- [ ] Consensus, wallet, exchange, RPC, public services, and release engineering have received independent security review.
- [ ] Critical and high-severity findings are remediated or explicitly accepted and disclosed.
- [ ] Independent miners, nodes, and wallet testers have completed documented beta tests.
- [ ] Legal, tax, sanctions, money-transmission, consumer-protection, and geographic requirements have been reviewed for the intended launch regions.
- [ ] No public claim exceeds the evidence recorded for the current release.

## Recorded evidence

- [Indexer backup and restore runbook](backup-restore-runbook.md) — automated isolated restore-copy verification covering SHA-256 equality, SQLite integrity, private permissions, restored snapshot height, and symlink rejection. This is repository-controlled verification, not a completed production restore drill or proof of infrastructure redundancy.

- [Native sanitizer testing](native-sanitizer-testing.md) — checksum-pinned ASan/UBSan execution of the custom exchange engine's 3,441-check regression suite. This focused gate does not cover carrier, consensus, wallet, networking, or third-party dependency paths and does not replace independent review or fuzzing.

- [Clean native runtime evidence](native-runtime-evidence.md) — automated Ubuntu 24.04 build, executable hashes, dynamic-library inventory, and SPDX runtime SBOM. This is operator-controlled CI evidence, not an independent reproducible-build result.

- [December 3, 2026 live app verification](https://xxgame-timexx.floot.app/status) — the public status page and read-only explorer were loaded from their production HTTPS URLs; indexed height, assets, pools, synchronization state, and the locked trading gates rendered successfully. The scheduled public-health workflow checks both surfaces every 30 minutes. This does not establish redundancy or independent monitoring.

- [Desktop trade audit scope and acceptance criteria](desktop-trade-audit-scope.md) — frozen review boundary and evidence requirements for the guided Windows trading path. This does not satisfy the independent-review requirement.
- [December 1, 2026 targeted security remediation](security-remediation-2026-12-01.md) — partial repository review, five findings remediated, and post-merge workflow verification. This does not satisfy the full independent-review requirement.

Until the applicable sections are complete, describe XGTX as public beta and do not enable the app to custody funds or execute native trades.
