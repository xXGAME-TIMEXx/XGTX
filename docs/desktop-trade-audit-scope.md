# Desktop trade audit scope and acceptance criteria

This document freezes the minimum review scope for the guided Windows desktop
trade path. It is an audit-readiness specification, not an audit report or a
claim that public real-funds trading is ready.

## In-scope trust boundary

The public web app may calculate and export a read-only quote. It must never
receive wallet passwords, recovery words, private keys, signed transactions, or
wallet RPC credentials.

The desktop signer:

1. accepts only `xgtx-desktop-swap-request-v1`;
2. treats every exported field as untrusted;
3. connects only to a loopback wallet RPC;
4. creates a non-relayed signed draft first;
5. requires a local maximum-fee entry and two distinct confirmations;
6. relays only the draft identified during the same local review.

The wallet RPC and daemon are separate in-scope components for an end-to-end
review because they construct, sign, validate, relay, and confirm the operation.

## Required reviewer coverage

A qualified independent reviewer must examine the exact release commit and:

- validate the order schema, canonical amount handling, asset/pool identifiers,
  quote expiry, deadline, fee ceiling, minimum output, and slippage binding;
- verify that altered, replayed, expired, oversized, ambiguous, and malformed
  orders fail closed;
- verify loopback-only RPC, authenticated credential handling, bounded response
  parsing, error handling, and secret-free logs;
- trace `xgtx_operation` and `xgtx_relay_operation` through wallet, daemon,
  mempool, consensus validation, exchange accounting, fee routing, and rollback;
- test buy and sell directions, insufficient balance, stale quote, peer loss,
  reorganization, restart, double submission, and interrupted broadcast;
- confirm that no website or remote service can authorize a signature or relay;
- verify release provenance, checksums, dependencies, installation scripts, and
  rollback instructions.

## Evidence required to pass

The review is considered complete only when the repository records:

- reviewer identity or firm and relevant experience;
- immutable commit SHA and release artifacts reviewed;
- dated scope and methodology;
- findings with severity, impact, reproduction, and remediation;
- evidence that every critical and high finding was fixed and re-reviewed;
- the final report or a public summary with sensitive exploit details withheld;
- CI results for the reviewed commit;
- two independently operated peers observed healthy;
- disposable-wallet buy and sell confirmations;
- restart, resynchronization, and confirmation checks after both directions.

## Automatic rejection conditions

The release must not pass when any of these are true:

- fewer than two independent peers are connected;
- the node or quote snapshot is unsynchronized or stale;
- a trade can bypass draft-only construction or either local confirmation;
- RPC is remotely reachable, unauthenticated, or accepts credentials in URLs;
- key material or credentials appear in an order, log, report, or web request;
- response sizes, amounts, identifiers, or expiry windows are not bounded;
- critical or high findings remain unresolved;
- the reviewed commit differs from the release commit.

## Current status

The desktop helper has automated adversarial tests and a dedicated CI workflow.
The public app keeps trade execution locked. Independent review, second-peer
evidence, and disposable-wallet end-to-end buy/sell evidence remain required.
