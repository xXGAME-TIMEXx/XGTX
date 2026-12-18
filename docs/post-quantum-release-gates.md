# Post-quantum release gates

This checklist is intentionally fail-closed. A blank or `BLOCKED` item means
hard fork 17 stays unscheduled and user-facing migration stays disabled.

| Gate | Evidence | Status |
|---|---|---|
| Canonical formats and parser attacks | `xgtx_post_quantum_tests` | AUTOMATED |
| v3 wire format, pruning and hashing | `cn_format_utils.pq_v3_*` | AUTOMATED |
| Activation and malformed transaction rejection | `tx_verification_utils.ver_input_proofs_rings` | AUTOMATED |
| Wallet construction and protected-decoy filtering | `xgtx_pq_wallet_lifecycle`; full Ubuntu compile | AUTOMATED |
| Isolated HF17 daemon mine/restart/rollback/remine/prune | `regtest_lifecycle.py` | AUTOMATED |
| Two-node public-testnet mining/sync/restart/rollback recovery | `public_testnet_rehearsal.py` | AUTOMATED |
| Daemon-backed migrate/protected-spend lifecycle | `xgtx_pq_wallet_lifecycle` under `regtest_lifecycle.py` | AUTOMATED |
| Encrypted backup/restore and watch-only refusal | wallet_storage.transparent_pq_* | AUTOMATED |
| Interrupted broadcast/restart/offline signing | Dedicated wallet fixture | BLOCKED |
| Pinned OpenSSL 3.5 ML-DSA round trip/tamper test | CI source checksum + provider-required test | AUTOMATED |
| Official NIST ML-DSA validation vectors | Pinned NIST ACVP decisions in CI | AUTOMATED |
| Resource/fee limits | `docs/post-quantum-resource-policy.md`; testnet stress review required | PARTIAL |
| Malformed PQ parser stress | `xgtx_pq_parser_stress`; deterministic ASan/UBSan evidence | AUTOMATED |
| Independent audit | Published reports and resolved findings | BLOCKED |
| Focused PQ build reproducibility | Two-build byte comparison on Ubuntu matrix | AUTOMATED |
| Reproducible release builds | Signed manifests for every release binary/platform | BLOCKED |
| Activation height | Separate reviewed release | BLOCKED |

## Current operational state

Last recorded automated evidence: `Post-quantum v3 build` run 37 at commit
`7e4d44e68038b41b0fb0bb3333ca26ff045bb16f`. The Ubuntu 24.04 lifecycle
confirmed funding, transparent migration, a protected ML-DSA-65 spend, and
on-chain confirmation. The isolated daemon lifecycle also passed restart,
rollback, replacement mining, and pruning. Ubuntu 22.04/24.04 reproducibility
jobs passed, as did all 15 pinned NIST ACVP ML-DSA-65 validation decisions.

- Public testnet HF17 activation height: **2 (experimental beta only)**
- Mainnet HF17 activation height: **not configured**
- User migration command: **not exposed**
- Recovery runbook: `docs/post-quantum-wallet-recovery.md`
- Existing v2 consensus: **unchanged**
- Marketing claim allowed: **“preparing for post-quantum migration”**
- Claims forbidden: **“quantum-proof,” “post-quantum secure,” or equivalent**
- Public beta notice and operator safeguards: `docs/post-quantum-public-testnet-beta.md`

