# Security remediation record — December 1, 2026

This record documents a targeted, read-only repository security review and the follow-up hardening merged in pull request [#4](https://github.com/xXGAME-TIMEXx/XGTX/pull/4). It is evidence of one limited review, not a complete independent audit of XGTX.

## Review result

The review reported:

- 2 high-severity findings;
- 2 medium-severity findings;
- 1 low-severity finding;
- no critical findings in the files reviewed.

Repository coverage was partial. The native consensus, wallet, exchange implementation, packaged wallet interface, dependencies, release archives, and live production configuration were not fully verified by this review.

## Remediation merged

Pull request [#4](https://github.com/xXGAME-TIMEXx/XGTX/pull/4) was squash-merged to `main` as commit [`36dd30ae857b92337a4adcc26a41dfb58856d485`](https://github.com/xXGAME-TIMEXx/XGTX/commit/36dd30ae857b92337a4adcc26a41dfb58856d485).

The merged changes:

- replaced predictable privileged staging paths with private root-owned staging;
- removed the diagnostics path that executed a staged binary from `/tmp`;
- required a separately verified, pinned production SSH host key;
- pinned privileged GitHub Actions dependencies to reviewed commit SHAs;
- added an application-wide indexer connection limit;
- changed the explorer RPC client to stop streaming after the configured 8 MB limit.

## Verification

The pull-request regression checks passed before merge. After merge, the current workflows passed on commit `36dd30ae857b92337a4adcc26a41dfb58856d485`:

- [XGTX indexer](https://github.com/xXGAME-TIMEXx/XGTX/actions/runs/46752959726);
- [Daemon public metrics candidate](https://github.com/xXGAME-TIMEXx/XGTX/actions/runs/46752959492);
- [Encrypted daemon startup diagnostics](https://github.com/xXGAME-TIMEXx/XGTX/actions/runs/46752959852).

The diagnostics workflow succeeded only after the production host key was independently verified and a dedicated unencrypted automation key was installed. The workflow captured and uploaded encrypted diagnostics and removed its runner-side key copy.

No production deployment was performed as part of this remediation verification.

## Remaining work

This record does not complete the project readiness checklist. In particular, XGTX still needs broader independent review of consensus, wallet and custody, exchange transaction construction, packaged clients, dependencies, release provenance, and live production configuration. The project must remain described as public beta until the applicable readiness evidence exists.
