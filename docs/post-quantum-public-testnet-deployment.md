# XGTX PQ public testnet deployment

This deploys the **experimental, unaudited, valueless** HF17 testnet. It does
not activate or modify XGTX mainnet.

## Required public warning

Every download, explorer, faucet and RPC landing page must show:

> XGTX PQ TESTNET BETA — experimental and not independently audited. Testnet
> coins have no promised monetary value. Protected spends are transparent.
> Do not describe this system as quantum-proof or use assets of value.

## Node layout

- At least two independently hosted seed nodes.
- Public P2P: TCP `58080`.
- Restricted RPC: HTTPS reverse proxy to loopback TCP `58081`.
- Wallet/admin RPC must never be exposed publicly.
- Each host uses a unique SSH key, firewall and non-root `xgtx` service account.

The hardened service template is
`contrib/systemd/xgtx-pq-testnet.service`. Add each other seed with a reviewed
`--add-priority-node host:58080` override. Do not copy mainnet data, wallets,
seeds, credentials or treasury keys onto a testnet host.

## Preflight gate

The release commit must pass `public_testnet_rehearsal.py`, the focused PQ
suite, malformed parser stress, ML-DSA ACVP vectors and reproducibility jobs.
Record the exact commit and binary SHA-256 on the public status page.

## Stop conditions

Stop public endpoints and preserve logs for consensus divergence, repeated
crashes, resource-limit bypass, signature/key failure, or unexpected mainnet
traffic. The beta can be reset without preserving test balances.
