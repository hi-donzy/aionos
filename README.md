# AionOS (`Bole` Kernel)

[![CI](https://github.com/hi-donzy/aionos/actions/workflows/ci.yml/badge.svg)](https://github.com/hi-donzy/aionos/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**AionOS** is a minimal Linux execution environment for untrusted autonomous workloads, centered on **`Bole`**: a zero-dependency control kernel written in Go and C99.

Untrusted agent processes never receive host credentials, direct write access to live repositories, or unmediated external network egress. Workloads run inside ephemeral branches (`pivot_root` + OverlayFS + `cgroups v2` containers or zero-NIC KVM MicroVMs), discard transient runtime state, pass air-gapped clean-room verification, and commit atomically only after dual cryptographic attestation from the offline verifier and a separate edge signing key.

---

## Kernel Architecture

| Subsystem | Source | Mechanism |
| :--- | :--- | :--- |
| **`Ring`** | `internal/ring`, `guest/ring-nano`, `web/src` | Edge Ed25519 / WebAuthn signing over canonical diff, taint level, and staged outbox view |
| **`Core`** | `internal/core` | Step/resource/wall-clock enforcement, N-way parallel `Race`, cross-model `Handoff`, `Compose` |
| **`Gate`** | `internal/gate`, `internal/proxy` | Host-side wire credential substitution, monotonic taint tracking, staged external write queue |
| **`Box`** | `internal/box`, `cmd/bole-shim` | Fail-closed `pivot_root` container driver and detached `AF_VSOCK` KVM MicroVM supervisor |
| **`Judge`** | `internal/judge` | Transient state stripping and zero-network clean-room verification |
| **`Tree`** | `internal/tree`, `internal/wal` | Content-addressed workspace snapshots, crash-safe WAL commit, read-only rootfs image store |
| **`Log`** | `internal/log` | `flock`-serialized hash-chained append-only ledger and read-only `.aios/memory` projection |

---

## Measured Characteristics (Linux x86_64 KVM)

| Metric | Value | Reproduction |
| :--- | :--- | :--- |
| External Go module dependencies | `0` | [`go.mod`](go.mod) (Go standard library only; no `go.sum`) |
| Edge C99 signer (`bole-ring-nano`) | `22,664 B` | `make verify-c` (standalone SHA-256/512 + RFC 8032 Ed25519) |
| `pivot_root` container cold step | `13.9 ms` | `go test -race -v ./internal/box` |
| KVM MicroVM memory snapshot freeze | `43 ms` | `0 B` resident guest RAM while suspended awaiting approval |
| Dual-partition read-only OS image | `91 MB` | `scripts/build-aios-distro.sh` (`416 ms` cold boot to PID 1) |

---

## Build & Test

Requirements: Go `>= 1.24` (tested on `1.27`), C99 compiler (`gcc` or `clang`), Linux kernel `>= 5.15` (optional `/dev/kvm` + `cloud-hypervisor` for hardware MicroVM isolation).

```bash
# Compile static Go binaries (bole, boled, bole-ring, bole-shim) and C99 guest/edge tools
make all

# Run full Go race-detector suite and RFC 8032 C99 self-test
make check
```

### Binaries

- `bin/boled` — Control daemon (HTTP API, embedded Ring review UI, `AF_VSOCK` egress proxy).
- `bin/bole` — Local/remote workspace CLI and JSON-RPC 2.0 `stdio` MCP server.
- `bin/bole-shim` — Detached session supervisor keeping KVM MicroVMs alive across `boled` restarts.
- `bin/bole-ring` / `bin/bole-ring-nano` — Go and zero-dependency `22 KB` C99 edge signing utilities.

---

## Status (`v0.1.x`)

`AionOS / Bole` is in **`0.1.x` rapid self-hosting development**:
- Built and dogfooded directly on Linux KVM hardware.
- **Wire protocols and on-disk ledger formats may break without notice across `0.1.x` releases.** Compatibility guarantees begin at `v0.2.0`.
- Threat model and security boundaries are documented in [`SECURITY.md`](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
