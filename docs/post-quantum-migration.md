# XGTX post-quantum migration

## Status

The source tree contains a consensus-neutral hybrid authorization format,
domain-separated signing transcript, activation-policy model and strict parser.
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
No provider is silently selected: consensus integration must pin an audited,
reproducible FIPS 204/205 implementation and fixed test vectors.

## Required work before activation

1. Add a versioned transaction field and weight rules; never use `tx_extra`.
2. Commit the PQ public key (or its collision-resistant commitment) when an
   output is created, so an attacker cannot substitute a key while spending.
3. Integrate a pinned ML-DSA-65 provider and NIST known-answer tests.
4. Add wallet key generation, encrypted storage, backup and recovery support.
5. Add block, mempool, reorg, pruning, hardware-wallet and RPC tests.
6. Benchmark verification and define per-block PQ verification limits.
7. Obtain independent cryptographic and consensus review.
8. Ship an optional-height release first. Set a required height only after
   migration tooling and network adoption are demonstrated.

Until all items are complete, describe XGTX as preparing for post-quantum
migration—not quantum-proof or post-quantum secure.
