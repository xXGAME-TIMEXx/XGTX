# Security Policy

XGTX is public-beta software. It has not completed an independent security audit and should not be treated as production-ready custody or exchange infrastructure.

## Report a vulnerability

Do not open a public issue for a vulnerability that could expose wallet secrets, enable theft, disrupt consensus, bypass authorization, or compromise public infrastructure.

Use GitHub's private vulnerability reporting feature for this repository. Include:

- affected release, commit, and component;
- operating system and architecture;
- reproduction steps or a minimal proof of concept;
- expected and observed behavior;
- potential impact;
- suggested mitigation, if known.

Never include recovery words, private keys, wallet files, passwords, RPC credentials, session links, or real customer data.

If private vulnerability reporting is unavailable, open a public issue containing no exploit details and ask the maintainer for a private reporting channel.

## Scope

Priority areas include consensus and reorganization behavior, transaction validation, wallet and key handling, wallet/daemon RPC exposure, exchange accounting and fee routing, public indexer authorization, release provenance, and build/deployment workflows.

## Supported versions

Only the newest GitHub release and the current default branch are evaluated for fixes. Earlier prereleases may remain vulnerable and should not be used after an updated release is available.

## Disclosure

Please allow reasonable time for investigation and a coordinated fix before public disclosure. The project will acknowledge valid reports, document affected versions, and publish remediation guidance when practical.

This policy does not represent an audit, certification, bug bounty, or guarantee of payment.