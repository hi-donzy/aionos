# Security Policy & Threat Model

## Threat Model

`Bole` treats all processes executing inside `Box` (model outputs, coding agents, third-party packages, and fetched repositories) as **untrusted workloads**.

### Security Boundaries Enforced by `Bole`
1. **Zero Credential Residence**: Real API tokens, SMTP credentials, and SSH private keys remain exclusively inside the host `Gate` process and are never injected into sandbox memory, environment variables, or filesystem mounts.
2. **Monotonic Taint Enforcement**: Reading restricted inputs raises the sandbox taint watermark across forks, KVM snapshot freezes/resumes, and handoffs, blocking outbound traffic to lower-clearance destinations. Taint attribution is session-scoped per `Box`, with unified Container/MicroVM egress approval holds and proxy outbox cancellation on box teardown.
3. **Filesystem & Network Isolation**:
   - High-risk tasks run inside zero-NIC hardware KVM MicroVMs (`cloud-hypervisor`) communicating solely over `AF_VSOCK`.
   - Standard Linux tasks run inside isolated `mount/pid/net/uts/ipc` namespaces with OverlayFS + `pivot_root` + `cgroups v2`. When an isolated rootfs is absent, `ContainerDriver` fails closed (`ErrUnisolatedFS`).
4. **Clean-Room Verification**: `Judge` discards transient runtime artifacts (`/tmp`, background processes, environment) and evaluates only the net workspace diff inside an offline clean-room environment.
5. **Dual-Signed Commit & Outbox Fence**: `Judge`'s Ed25519 proof binds immutable goal contract, rule-suite, and evidence digests, rejecting cross-goal seal transfers and rule-suite substitution. Workspace commits and irreversible external actions (SMTP send, SSH mutation, Git push) execute only after verifying both an offline `Judge` proof and an edge `Ring` signature bound to the exact rendered review summary and base tree hash. Crashes after external dispatch attempts lock the action slot fail-closed to prevent duplicate side-effects on restart.

### Cryptographic Implementations
- **Host Kernel & Daemon (`internal/ring`, `internal/pqc`, `internal/judge`, `cmd/boled`)**: Go standard library `crypto/ed25519` (with small-order E[8] torsion-point rejection in `ring.VerifySeal`), `crypto/mldsa` (FIPS 204 ML-DSA-65 hybrid signatures), `crypto/sha256`, and `crypto/tls` (TLS 1.3 minimum when serving `--tls-auto` or explicit certificates).
- **C99 Edge Signer (`guest/ring-nano`)**: OpenSSL `libcrypto` EVP (`EVP_PKEY_ED25519`, `EVP_Q_digest`, `RAND_bytes`, `OPENSSL_cleanse`) with `0600` keyfiles and hardened PIE/RELRO/BIND_NOW binaries.
- **External Ring Signers (`cmd/bole-ring`, `guest/ring-nano`)**: Zone-1 Ed25519 signing utilities (`bole-ring`, `bole-ring-nano`) and standalone external Ring clients communicating over the `/v2/*` API. Both `bole-ring` and `bole-ring-nano` require interactive `/dev/tty` `YES` human confirmation with terminal control/bidi sanitization over the canonical review view by default (`--non-interactive-unsafe` for automated harness runs only).
- **Verification**: Run `./scripts/security-check.sh` to execute C99 ASan/UBSan builds, ELF hardening checks, `go vet`, `go test -race`, and fuzz smoke targets.

### Out-of-Scope Assumptions
1. **Host Kernel & Hypervisor Integrity**: `Bole` assumes an uncompromised host Linux kernel, KVM hypervisor, physical hardware, and `boled` binary.
2. **Microarchitectural Side-Channels**: Cross-core speculative execution and hardware timing attacks are out of scope.
3. **Operator-Approved Actions**: If an external action or diff is accurately displayed on the `Ring` review surface and explicitly signed by the human operator, `Bole` executes it by design.

## Reporting Vulnerabilities

Report security bugs via GitHub Private Vulnerability Reporting at `https://github.com/hi-donzy/aionos/security/advisories/new` with:
1. Exact file and line references;
2. A minimal reproducible exploit input, race interleaving, or failing `go test -race` test case.
