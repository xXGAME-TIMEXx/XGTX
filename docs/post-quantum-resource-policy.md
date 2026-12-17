# Proposed transparent-PQ resource and fee policy

This is a review proposal, not a mainnet activation rule. HF17 remains
unscheduled on mainnet; the height-1 testnet beta is experimental and wallet
migration remains disabled in the public CLI.

## Measured fixed costs

Pinned OpenSSL 3.5.10 CI reports the same canonical sizes on Ubuntu 22.04 and
24.04:

- ML-DSA-65 public key: 1,952 bytes;
- ML-DSA-65 signature: 3,309 bytes;
- canonical XGTX authorization: 5,305 bytes;
- indexed single-proof set: 5,320 bytes.

Observed verification means were 205 microseconds on the Ubuntu 22.04 runner
and 144 microseconds on the Ubuntu 24.04 runner. Timing is diagnostic and must
never become a consensus validity condition.

## Conservative initial limits proposed for testnet

| Limit | Proposal | Approximate PQ payload ceiling |
|---|---:|---:|
| Proofs per transaction | 16 | 85,120 bytes |
| Proof bytes per transaction | 96 KiB | 98,304 bytes |
| Proofs per block | 128 | 680,960 bytes |
| Proof bytes per block | 768 KiB | 786,432 bytes |

Both the count and byte limit apply; the lower effective limit wins. Rejected
transactions must not consume the block verification budget. These values are
deliberately below the current implementation maxima and require daemon-backed
throughput, mempool, reorg, and fee testing before they can be adopted.

## Fee treatment

PQ commitments and proofs must remain in weight-accounted transaction fields.
They receive no fee exemption or discount. The normal per-byte fee therefore
charges the large ML-DSA proof directly. A future testnet may add a verification
surcharge only if measured CPU exhaustion is not adequately priced by weight.

No fixed XGTX-denominated surcharge is proposed before fee-market and exchange
review. Hard-coding one from current market prices would be unstable.

## Required evidence before adoption

1. Repeat benchmarks on every supported release architecture.
2. Fill blocks at each proposed boundary and measure validation and reorg time.
3. Confirm mempool and block admission enforce identical limits.
4. Confirm pruned nodes retain commitments and can validate reconstructed data.
5. Review denial-of-service behavior with worst-case invalid signatures.
6. Obtain independent consensus and cryptographic sign-off.
