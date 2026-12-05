# XGTX post-quantum migration

## Status

The source tree contains a consensus-neutral hybrid authorization format,
domain-separated signing transcript, activation-policy model, strict parser,
and an OpenSSL 3.5 provider adapter exercised with a real ML-DSA-65
key-generation/sign/verify/tamper test. It also includes SHA3-256 output-key
commitments and fail-closed per-transaction/per-block verification budgets.
An indexed, canonical proof-set container is ready for a future dedicated
transaction field; duplicate, unordered, truncated and trailing proofs fail.
Wallet-facing key generation and signing APIs export canonical standardized
key material, reject malformed imported key pairs, and expose a fail-closed
provider startup self-test.
A consensus-facing spend validator now enforces activation heights, exact input
indexes, output-key commitments, classic-authorization binding, signature
verification, and block budgets. It remains detached from transaction v2.

An experimental transaction-v3 wire layout is now integrated behind unscheduled
hard-fork version 17. Each output's 38-byte commitment is stored in the hashed,
unprunable prefix. The indexed proof set is stored after the RingCT proof in the
prunable section. Binary and JSON serializers, prunable hashing, pruning-summary
parsing, RingCT dispatch, database v3/RCT accounting, and pre-activation version
rejection have v3 paths. No published network schedule activates hard fork 17.
It does **not** activate post-quantum consensus rules on the public network.

This distinction is intentional. ML-DSA-65 public keys and signatures are 1,952
and 3,309 bytes. SLH-DSA-SHA2-128s signatures are 7,856 bytes. They cannot be
safely inserted into XGTX's existing `tx_extra`, whose mempool admission limit
is much smaller. A new transaction field/version must account for their weight.

## Selected construction

The first candidate is hybrid Ed25519/CLSAG plus ML-DSA-65. A valid hybrid spend
must satisfy the existing XGTX authorization **and** the post-quantum signature.
The post-quantum transcript binds:

- a fixed `XGTX-HYBRID-AUTH-V1` domain;
- the genesis hash, preventing cross-network replay;
- the transaction-prefix hash;
- a hash of the existing classic authorization;
- the algorithm identifier and post-quantum public key.

SLH-DSA-SHA2-128s has a reserved identifier as a diversity/fallback candidate.
No provider is silently selected. The adapter fails closed when the requested
algorithm is unavailable or any key/signature shape is non-canonical.
Consensus release builds must pin OpenSSL and add NIST known-answer vectors.

## Required work before activation

1. Complete transaction-v3 construction in the software wallet and miner, using
   the implemented wire fields; never use `tx_extra`.
2. Add a backward-compatible database side table for output PQ commitments and
   require a match while spending, including migration, detach and reorg tests.
3. Pin the ML-DSA-65 provider build and add NIST known-answer tests.
4. Add wallet key generation, encrypted storage, backup and recovery support.
5. Add block, mempool, reorg, pruning, hardware-wallet and RPC tests.
6. Benchmark verification and replace the conservative draft verification
   limits with reviewed mainnet constants.
7. Obtain independent cryptographic and consensus review.
8. Ship an optional-height release first. Set a required height only after
   migration tooling and network adoption are demonstrated.

Until all items are complete, describe XGTX as preparing for post-quantum
migration—not quantum-proof or post-quantum secure.
