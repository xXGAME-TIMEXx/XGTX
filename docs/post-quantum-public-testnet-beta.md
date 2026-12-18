# XGTX PQ public testnet beta

## Status

HF17 is activated at height 2 on **XGTX testnet only**. Height 1 preserves the
version-15 genesis boundary; mainnet and stagenet
remain unchanged. This network exists for public interoperability, mining,
wallet, reorganization, resource-limit and adversarial testing.

> **EXPERIMENTAL PUBLIC TESTNET — NO ASSETS OF VALUE**
>
> XGTX's transparent hybrid post-quantum authorization has not completed an
> independent cryptographic, consensus or privacy audit. Protected spends are
> transparent and identify the protected output. Do not describe this beta as
> quantum-proof, quantum-secure or production-ready.

## Allowed use

- Create testnet wallets and transparent-PQ diagnostic addresses.
- Mine valueless testnet XGTX.
- Exercise migration and protected-spend lifecycle tooling.
- Operate public testnet peers, RPC endpoints and explorers with normal abuse
  controls and rate limits.
- Report reproducible failures and security findings privately before public
  disclosure.

## Prohibited assumptions

- Testnet XGTX has no promised monetary value.
- Passing CI does not establish cryptographic or economic security.
- The testnet schedule is not a promise of mainnet activation.
- No production wallet, exchange, bridge or liquidity pool should accept this
  beta as a security guarantee.

## Operator safeguards

1. Use `--testnet` and a separate testnet data directory and wallet.
2. Never reuse mainnet keys, seeds, RPC credentials or treasury addresses.
3. Rate-limit public RPC; do not expose administrative wallet RPC methods.
4. Publish the warning above beside every faucet, wallet download and explorer.
5. Preserve logs and exact binary/source revisions for incident reproduction.
6. Stop public endpoints for consensus divergence, repeated crashes, bypassed
   verification limits or any suspected key/signature failure.

Deployment topology and the hardened service template are documented in
`docs/post-quantum-public-testnet-deployment.md`.

## Mainnet gate

Mainnet HF17 remains unscheduled. Mainnet activation still requires an
independent audit, resolved findings, sustained public-testnet operation,
reorganization/resource trials, reproducible release artifacts and a separate
reviewed activation release.
