# XGTX transparent post-quantum audit package

## Scope and security claim

This branch implements an **experimental, opt-in, transparent** hybrid
authorization path using classic XGTX authorization plus ML-DSA-65. It does
not make existing v2 outputs post-quantum secure, and it does not preserve
RingCT sender privacy for protected spends.

Hard fork 17 is deliberately unscheduled. No production activation is
authorized by this document.

## Consensus surfaces for review

| Surface | Primary files | Required property |
|---|---|---|
| Canonical PQ encoding | `src/xgtx_post_quantum/hybrid.*`, `consensus.*` | No ambiguous or trailing encodings |
| Provider integration | `src/xgtx_post_quantum/openssl_provider.*` | ML-DSA-65 only; fail closed if unavailable |
| Transaction format | `src/cryptonote_basic/cryptonote_basic.h` | Commitments hashed and unprunable; proofs prunable |
| Non-input validation | `src/cryptonote_core/tx_verification_utils.cpp` | Version, commitment and complete proof-set checks |
| Input validation | `src/cryptonote_core/blockchain.cpp` | Resolve every ring member; never mix migration/protected modes |
| Wallet construction | `src/wallet/wallet2.cpp` | Self migration only; 16 legacy members; protected decoys excluded |
| Key storage | `src/wallet/wallet2.cpp` | Encrypted full-wallet storage; omitted from watch-only/background files |
| RPC decoy metadata | daemon RPC output-distribution handlers | Commitment state derived from authoritative chain data |

## Invariants

1. Transaction v3 is rejected before `HF_VERSION_XGTX_POST_QUANTUM`.
2. Each v3 output has exactly one canonical 38-byte commitment.
3. A migration input has exactly 16 ring members, all legacy, and no PQ proof.
4. A protected input has exactly one committed ring member and one indexed proof.
5. Migration and protected inputs cannot coexist in one transaction.
6. The PQ key must match the on-chain commitment.
7. The PQ signature binds the chain genesis, transaction prefix and completed
   classic authorization hash.
8. Parsing and verification resource limits fail closed.
9. Wallet migration never sends to an address outside the same wallet.
10. Unsupported providers or algorithms cannot silently downgrade security.

## Automated evidence

The `Post-quantum v3 build` workflow must build and run:

- `xgtx_post_quantum_tests` for canonical encoding, provider integration,
  transcript binding, adversarial inputs and verification budgets;
- `cn_format_utils.pq_v3_*` for wire-format, hash and pruning behavior;
- `tx_verification_utils.ver_input_proofs_rings` for activation boundaries,
  proofless migration, malformed commitments and incomplete proof sets.
- `wallet_storage.transparent_pq_*` for encrypted full-wallet recovery and
  omission of the signing key from watch-only wallets;
- `xgtx_pq_benchmark` on Ubuntu 22.04 and 24.04, including two-build byte
  comparison of the focused PQ benchmark binary.
- `regtest_lifecycle.py` for explicitly isolated HF17 activation, mining,
  persistent restart, rollback, replacement mining and pruning. With
  `xgtx_pq_wallet_lifecycle`, it also funds a software wallet, confirms a
  legacy-to-v3 migration, constructs a singleton-ring protected spend, relays
  its bound ML-DSA-65 authorization, mines it, and confirms it in the wallet.

The latest recorded passing evidence is workflow run 37 at commit
`7e4d44e68038b41b0fb0bb3333ca26ff045bb16f`. Both benchmark/reproducibility
matrix jobs passed. The pinned NIST ACVP verifier matched all 15 expected
ML-DSA-65 decisions (3 valid and 12 invalid).

Timing output is diagnostic only. Hardware-dependent timing is never a
consensus pass/fail rule.

The proposed testnet resource ceilings and fee treatment are in
`docs/post-quantum-resource-policy.md`. Reviewers must treat them as proposals,
not deployed consensus values.

## Independent review requests

- Cryptography: domain separation, transcript construction, OpenSSL provider
  usage, key validation, KAT provenance and downgrade behavior.
- Consensus: reorg/undo, pruning, mempool/block parity, proof accounting,
  database resolution and mixed-version behavior.
- Privacy: unmistakable UI warnings, single-member protected rings and metadata
  leakage.
- Wallet: backup/restore, offline signing, interrupted migration, dishonest RPC
  responses and hardware/multisig refusal.

## Activation blockers

The feature must remain disabled until all of these are closed with recorded
evidence:

- independent cryptographic, consensus and privacy audit;
- interrupted-migration/restart test;
- offline-signing and dishonest-daemon integration test;
- reviewed transaction/block resource limits and fee policy;
- reproducible builds for every supported release platform;
- a separately reviewed activation release and publicly announced height.

## Reviewer sign-off

| Review | Reviewer | Report/version | Result |
|---|---|---|---|
| Cryptography | Unassigned | — | BLOCKED |
| Consensus | Unassigned | — | BLOCKED |
| Privacy | Unassigned | — | BLOCKED |
| Wallet/recovery | Unassigned | — | BLOCKED |

