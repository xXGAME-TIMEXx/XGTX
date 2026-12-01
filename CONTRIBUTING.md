# Contributing to XGTX

XGTX is an early public-beta native blockchain. Contributions are welcome, but safety-critical changes require evidence and review.

## Before contributing

- Read the README and the documentation under `docs/`.
- Use a test wallet and isolated test data.
- Never commit recovery words, private keys, wallet files, passwords, RPC credentials, deployment keys, session links, or personal data.
- Do not represent an operator-run test as independent validation.
- Do not claim a price, guaranteed return, audit, bridge, custody feature, or production readiness unless verifiable evidence is included.

## Pull requests

Keep each pull request focused. Include:

- the problem and intended behavior;
- affected consensus, wallet, exchange, RPC, indexer, or deployment surfaces;
- test commands and results;
- compatibility and rollback notes;
- security implications;
- documentation updates.

Consensus, emission, genesis, transaction validation, fee routing, key handling, release, and deployment changes should receive independent review before merge.

## Testing

Run the narrowest relevant tests and the full project checks appropriate to the changed component. Record exact commands, platform, commit, pass/fail counts, and skipped tests. A passing unit test does not establish network or production safety.

## Responsible development

Keep wallet and daemon RPC bound to localhost unless a reviewed authenticated deployment requires otherwise. Avoid logging secrets. Treat external input, peer data, RPC parameters, release artifacts, and deployment configuration as untrusted.

By contributing, you agree that your contribution remains subject to the licenses and third-party notices already present in the source tree and release source archive. This file does not create or replace a project license.