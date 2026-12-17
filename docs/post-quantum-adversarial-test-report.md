# Post-quantum adversarial test report

Date: 2026-12-17

## Verdict

**CONDITIONAL — suitable for continued independent-audit preparation, not ready
for activation or a security claim.**

No critical or high-severity defect was confirmed by the focused local checks
described below. This is not an independent audit and does not establish that
the construction or implementation is secure.

## Scope

The focused review covered the experimental transparent hybrid authorization
implementation in:

- `src/xgtx_post_quantum/hybrid.*`
- `src/xgtx_post_quantum/consensus.*`
- `src/xgtx_post_quantum/openssl_provider.*`
- `src/xgtx_post_quantum/transparent.*`
- `tests/xgtx_post_quantum/*`

The review specifically exercised canonical decoding, truncation and trailing
data, unknown schemes, signature and transcript mutation, key substitution,
activation boundaries, proof-index ordering, verification budgets, arithmetic
overflow, malformed proof sets and oversized proof-set rejection.

## Evidence produced

### Provider-backed sanitizer suite

The focused PQ test executable was compiled directly with GCC 14.2 and:

```text
-std=c++17 -O1 -g -Wall -Wextra -Werror
-fsanitize=address,undefined -fno-omit-frame-pointer
```

It ran against OpenSSL 3.5.10 with `XGTX_REQUIRE_PQ_PROVIDER=1` and completed:

```text
PQ canonical proof benchmark: 1000 round trips in 37 ms
xgtx post-quantum format checks passed
```

AddressSanitizer and UndefinedBehaviorSanitizer reported no defect. LeakSanitizer
could not run in the execution container because the process is traced; leak
coverage therefore remains an external-CI requirement.

### Malformed-input parser stress

`xgtx_pq_parser_stress` is a deterministic regression target that sends
variable-length malformed data to all four public PQ decoders. It completed:

```text
PASS: 200001 deterministic malformed PQ parser attempts completed
```

The run used AddressSanitizer and UndefinedBehaviorSanitizer. It also exercised
the proof-set size ceiling with a 512 KiB + 1 input.

### Arithmetic boundary regression

The PQ verification-budget test now attempts to add `SIZE_MAX` and `1`. The
overflow is rejected and the rejected transaction consumes neither the
authorization count nor byte budget.

### Compiler static analysis

GCC `-fanalyzer`, `-Wall`, `-Wextra` and `-Wpedantic` completed on the focused
PQ sources and stress target without a diagnostic.

## Confirmed findings

No confirmed critical, high, medium or low vulnerability was produced by this
focused pass.

That result must not be interpreted as proof of absence. The review was bounded
to the PQ component and its direct parser/consensus helpers.

## Remaining blockers

1. Independent cryptographic review of transcript construction, domain
   separation, provider use and hybrid security assumptions.
2. Independent consensus review of activation, reorg and mixed-version behavior.
3. Full CMake build and complete repository test suite in CI.
4. LeakSanitizer or equivalent memory-leak coverage outside a traced container.
5. Coverage-guided fuzzing for sustained periods with a preserved corpus.
6. Testnet-only block, mempool, reorg, restart and resource-exhaustion trials.
7. Privacy review of the intentionally transparent protected-spend design.
8. Resolution and independent retest of any future audit findings.

## Release rule

PR #49 remains draft and HF17 remains unactivated on mainnet. A valueless,
prominently warned public testnet beta may exercise HF17. Allowed mainnet
language remains **“preparing for post-quantum migration.”** Do not describe current XGTX mainnet as
post-quantum secure, quantum-proof or quantum-resistant.
