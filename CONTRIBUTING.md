# Contributing to AionOS (`Bole` Kernel)

Thank you for contributing. `Bole` prioritizes small, deterministic code with minimal dependencies and strict boundary checks.

## Engineering Requirements

1. **Zero External Go Dependencies**: [`go.mod`](go.mod) uses the Go standard library only. Do not add third-party Go modules; `go.sum` must not exist (`test ! -e go.sum`).
2. **Strict C99 Compilation**: Changes under `guest/ring-nano` and `guest/vsockd` must compile cleanly with `-std=c99 -Wall -Wextra -Werror -Wformat=2` (and `-fsanitize=address,undefined`) and pass `./bin/bole-ring-nano selftest`.
3. **Fail-Closed Boundaries**: Enforce invariants explicitly at module edges (`Ring`, `Core`, `Gate`, `Box`, `Judge`, `Tree`, `Log`). Avoid silent fallbacks or speculative abstractions.

## Local Verification Gate

Before opening a pull request, run both checks on Linux:

```bash
# Build Go + C99 binaries, run full Go -race suite, and run RFC 8032 self-test
make check

# Run C99 ASan/UBSan checks, ELF hardening checks, go vet, -race, and fuzz smoke tests
./scripts/security-check.sh
```

## Pull Request & Commit Discipline

- **Focused Commits**: Separate structural refactors (`refactor(...)`) from behavioral changes (`feat(...)`, `fix(...)`). Target small diffs (`1–3` files, under `150` net changed lines per commit) using Conventional Commits.
- **Regression Tests**: Every bug fix or boundary edge case must include a deterministic regression test (under `go test -race`) or fuzz corpus case covering the failure mode.
- **Public Artifacts Only**: Do not include personal paths, host IPs, credentials, or unpublished research draft citations in code, comments, or commit messages.

## Security Issues

Do not open public issues for security vulnerabilities. Report them privately as described in [`SECURITY.md`](SECURITY.md).
