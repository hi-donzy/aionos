# Security Policy & Threat Model

## Threat Model

`Bole` treats all processes executing inside `Box` (model outputs, coding agents, third-party packages, and fetched repositories) as **untrusted workloads**.

### Security Boundaries Enforced by `Bole`
1. **Zero Credential Residence**: Real API tokens, SMTP credentials, and SSH private keys remain exclusively inside the host `Gate` process and are never injected into sandbox memory, environment variables, or filesystem mounts.
2. **Monotonic Taint Enforcement**: Reading restricted inputs raises the sandbox taint watermark across forks, KVM snapshot freezes/resumes, and handoffs, blocking outbound traffic to lower-clearance destinations.
3. **Filesystem & Network Isolation**:
   - High-risk tasks run inside zero-NIC hardware KVM MicroVMs (`cloud-hypervisor`) communicating solely over `AF_VSOCK`.
   - Standard Linux tasks run inside isolated `mount/pid/net/uts/ipc` namespaces with OverlayFS + `pivot_root` + `cgroups v2`. When an isolated rootfs is absent, `ContainerDriver` fails closed (`ErrUnisolatedFS`).
4. **Clean-Room Verification**: `Judge` discards transient runtime artifacts (`/tmp`, background processes, environment) and evaluates only the net workspace diff inside an offline clean-room environment.
5. **Dual-Signed Commit & Outbox Fence**: Workspace commits and irreversible external actions (SMTP send, SSH mutation, Git push) execute only after verifying both an offline `Judge` proof and an edge `Ring` signature bound to the exact rendered review summary and base tree hash. Crashes after external dispatch attempts lock the action slot fail-closed to prevent duplicate side-effects on restart.

### Out-of-Scope Assumptions
1. **Host Kernel & Hypervisor Integrity**: `Bole` assumes an uncompromised host Linux kernel, KVM hypervisor, physical hardware, and `boled` binary.
2. **Microarchitectural Side-Channels**: Cross-core speculative execution and hardware timing attacks are outside `v0.1.x` scope.
3. **Operator-Approved Actions**: If an external action or diff is accurately displayed on the `Ring` review surface and explicitly signed by the human operator, `Bole` executes it by design.
4. **Pre-`v0.2` Format Stability**: Wire protocols and on-disk ledger schemas may change between `0.1.x` commits.

## Reporting Vulnerabilities

Report security bugs via GitHub Private Vulnerability Reporting at `https://github.com/hi-donzy/aionos/security/advisories/new` with:
1. Exact file and line references;
2. A minimal reproducible exploit input, race interleaving, or failing `go test -race` test case.
