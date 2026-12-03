# Native sanitizer testing

The `Native sanitizer gate` workflow builds the checksum-pinned canonical
XGTX source on Ubuntu 24.04 with AddressSanitizer and UndefinedBehaviorSanitizer,
then runs every test registered with CTest.

## What it detects

- out-of-bounds and use-after-free memory access;
- double free and invalid free;
- detectable memory leaks;
- signed integer, alignment, shift, and other undefined behavior;
- native-test crashes that only appear in instrumented builds.

The workflow fails when the source digest differs, no tests are discoverable,
the sanitized build fails, a test fails, or either sanitizer reports an error.
The generated CTest inventory is retained as workflow evidence.

## Reproduce

Use an isolated Ubuntu 24.04 environment with the dependencies and exact source
digest recorded in `.github/workflows/native-sanitizers.yml`. Configure with
the same sanitizer compiler and linker flags, build with tests enabled, then run:

```bash
ctest --test-dir build-sanitized --output-on-failure --timeout 300
```

## Limitations

Sanitizers detect defects reached by the executed tests; they do not prove that
untested paths are safe. They do not replace fuzzing, protocol-invariant review,
peer/network fault testing, independent code review, or live disposable-wallet
validation. A passing run is necessary pre-audit evidence, not certification.
