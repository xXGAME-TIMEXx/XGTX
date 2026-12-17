# Transparent post-quantum migration rules

> **Privacy warning:** The ML-DSA construction in this branch is an opt-in
> **transparent** post-quantum path. Revealing its public key and proof identifies
> the protected output being spent. It must never be advertised or rendered as
> a private RingCT transfer. Existing private XGTX addresses remain v2.

## Current implementation status

The branch contains a domain-separated hybrid authorization format, strict
canonical parsers, SHA3-256 output-key commitments, proof verification budgets,
and an OpenSSL 3.5+ ML-DSA-65 provider with key generation, signing,
verification, tamper rejection, and startup self-test coverage.

Experimental transaction v3 is integrated behind unscheduled hard fork 17.
Commitments are stored in the hashed, unprunable prefix; indexed proofs are
stored after RingCT in the prunable section. Binary and JSON serialization,
prunable hashing, pruning-summary parsing, RingCT dispatch, database accounting,
and pre-activation rejection have v3 paths.

The software wallet can generate an unmistakably transparent `XGTX-TPQ1-`
address. Its ML-DSA private key is kept in the encrypted keys file, omitted from
watch-only/background files, validated when reloaded, and scrubbed when its
storage is replaced or destroyed. The v3 builder attaches a commitment to every
output, including change, and wallet finalization signs completed RingCT
authorization data. The isolated integration fixture confirms both a migration
and a subsequent protected ML-DSA-65 spend on chain. User-facing sending remains
disabled.

ML-DSA-65 public keys and signatures are 1,952 and 3,309 bytes. They are stored
in dedicated weight-accounted v3 fields, never in `tx_extra`. SLH-DSA-SHA2-128s
has a reserved identifier only; no provider is silently selected.

This document defines the safety boundary for creating and spending XGTX
transparent-PQ outputs. It is a design specification, not an activation plan.
Hard fork 17 remains unscheduled.

## Why protected spends cannot use an anonymous ring

The existing RingCT signature proves ownership of one member of a ring without
revealing which member. The ML-DSA proof identifies a committed PQ public key.
If several ring members were accepted, a transaction could combine a classic
signature for one member with a PQ signature for a different member. Binding
both signatures to the same transaction hash does not prove that they authorize
the same output.

Consequently, a transparent-PQ spend must use a single-member ring. This reveals
the spent output, which matches the address's explicit transparent privacy class.

## Two transaction modes

### 1. Legacy migration

A migration transaction spends only legacy, uncommitted outputs using normal
RingCT rules and creates only v3 outputs carrying canonical PQ commitments.

Every member of every input ring must resolve to a legacy output. If even one
ring member has a PQ commitment, the input is not eligible for migration. This
prevents a protected output from being spent without its ML-DSA key while the
actual RingCT member remains hidden.

Migration transactions carry no PQ spend proofs. They still require all normal
classic signatures, key-image checks, fees, unlock rules, and output checks.

### 2. Protected spend

A protected-spend transaction spends only v3 committed outputs. Each input:

- has exactly one ring member;
- resolves to a canonical on-chain PQ commitment;
- has exactly one proof at the matching input index;
- uses a PQ public key matching that output commitment;
- binds the ML-DSA signature to the genesis hash, transaction-prefix hash, and
  completed classic RingCT authorization hash.

All outputs, including change, carry canonical PQ commitments. Migration and
protected inputs must not be mixed in one transaction.

## Activation stages

1. **Code-only:** reject v3 before hard fork 17. This is the current state.
2. **Migration window:** permit legacy-only migration transactions and protected
   spends. Existing v2 transactions remain valid.
3. **Optional adoption:** wallets expose migration with an unavoidable privacy
   warning and explicit confirmation.
4. **Reviewed enforcement:** only after recovery tests, reorg/pruning tests,
   benchmarks, provider pinning, official KATs, and independent review may a
   later release consider requiring protected outputs.

No **mainnet** activation height should be published until every rule above is
implemented as consensus code and covered by end-to-end tests. The public
testnet beta schedule is documented separately and carries no mainnet promise.

## Required before activation

1. Add interrupted-broadcast/restart coverage for migration and protected
   spends.
2. Add dishonest-daemon and offline-signing integration tests.
3. Complete testnet stress testing and review the proposed resource/fee limits.
4. Keep the release provider and NIST ACVP vector source pinned and review any
   provider or vector revision before updating either pin.
5. Benchmark verification and finalize reviewed transaction and block limits.
6. Obtain independent cryptographic, privacy, and consensus review.
7. Publish a mainnet activation height only in a later reviewed release. The
   height-1 public testnet beta is not a mainnet activation commitment.

Until then, describe XGTX as preparing for post-quantum migration—not
quantum-proof or post-quantum secure.

The live release-gate matrix and external-review scope are maintained in
`docs/post-quantum-release-gates.md` and `docs/post-quantum-audit-package.md`.
Backup, restore, interruption, and rollback procedures are documented in
`docs/post-quantum-wallet-recovery.md`.
