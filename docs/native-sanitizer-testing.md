# Native sanitizer testing

The `Native sanitizer gate` workflow downloads and checksum-verifies the
canonical XGTX source archive, then runs the source's dedicated exchange-engine
test harness on Ubuntu 24.04 with AddressSanitizer and
UndefinedBehaviorSanitizer enabled.

This focused gate instruments XGTX's custom asset, AMM, liquidity-provider,
fee, conservation, persistence, rollback, restart, reorganization, and
deterministic-replay logic. The ordinary clean native-runtime workflow remains
responsible for compiling the complete daemon and wallet runtime.

## What it detects

- out-of-bounds and use-after-free memory access reached by the exchange tests;
- double free, invalid free, and detectable memory leaks;
- signed integer, alignment, shift, and other undefined behavior;
- exchange-engine crashes that only appear in instrumented builds;
- failure of the 3,441-check engine regression suite.

The workflow fails when the canonical source digest differs, the dedicated test
runner is missing, compilation fails, any check fails, the expected test summary
is absent, or either sanitizer reports an error. The output and source metadata
are retained as workflow artifacts.

## Reproduce

Use an isolated Ubuntu 24.04 environment with `build-essential` and
`libssl-dev`. Download the source and verify the exact digest recorded in
`.github/workflows/native-sanitizers.yml`, then run from the extracted source
root:

```bash
ASAN_OPTIONS='detect_leaks=1:halt_on_error=1:strict_string_checks=1:check_initialization_order=1' \
UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1' \
XGTX_SANITIZE=1 bash tests/xgtx_exchange/run-tests.sh
```

## Scope and limitations

This is deliberately a focused sanitizer gate. A complete ASan/UBSan build of
the Monero-derived runtime exceeded the hosted runner's two-hour job limit
before tests began; treating that timeout as a security result would be
misleading. The full runtime still receives a separate clean compile and binary
inventory, while this fast gate gives repeatable sanitizer coverage to the
custom XGTX exchange engine.

Sanitizers detect defects reached by executed tests; they do not prove that
untested paths are safe. This gate does not instrument native carrier,
RingCT/consensus, wallet, networking, or third-party dependency paths. It does
not replace fuzzing, protocol-invariant review, peer/network fault testing,
independent code review, or live disposable-wallet validation. A passing run is
pre-audit evidence, not certification.
