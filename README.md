# AionOS (`Bole` Kernel)

[![CI](https://github.com/hi-donzy/aionos/actions/workflows/ci.yml/badge.svg)](https://github.com/hi-donzy/aionos/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**AionOS** is a minimal Linux execution environment for untrusted autonomous workloads, centered on **`Bole`**: a control kernel written in Go (standard library only; `0` external Go modules, no `go.sum`) and C99.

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
| Edge C99 signer (`bole-ring-nano`) | `18,568 B` | `make verify-c` (OpenSSL `libcrypto` Ed25519 + SHA-256, RFC 8032) |
| `pivot_root` container cold step | `13.9 ms` | `go test -race -v ./internal/box` |
| KVM MicroVM memory snapshot freeze | `43 ms` | `0 B` resident guest RAM while suspended awaiting approval |
| Dual-partition read-only OS image | `91 MB` | `scripts/build-aios-distro.sh` (`416 ms` cold boot to PID 1) |

---

## Build & Test

Requirements: Go `>= 1.24` (tested on `1.27`), C99 compiler (`gcc` or `clang`), OpenSSL 3 development headers (`libssl-dev` / `-lcrypto`), and Linux kernel `>= 5.15`.

```bash
# Compile static Go binaries (bole, boled, bole-ring, bole-shim) and C99 guest/edge tools
make all

# Run full Go race-detector suite and RFC 8032 C99 self-test
make check
```

### Execution Backends

| Backend | Prerequisites & Isolation Behavior |
| :--- | :--- |
| **Linux Container** | `pivot_root` + OverlayFS + `mount/pid/net/uts/ipc` namespaces + `cgroups v2` with an isolated rootfs directory; runs on Linux hosts without `/dev/kvm` and fails closed with `ErrUnisolatedFS` if an isolated rootfs is absent. |
| **KVM MicroVM** | `/dev/kvm` + `cloud-hypervisor` + guest `vmlinux` / `rootfs.img`; required for `high_risk` goals, running a zero-NIC guest over `AF_VSOCK`. |

### Binaries

- `bin/boled` — Control daemon (HTTP API, embedded Ring review UI, `AF_VSOCK` egress proxy).
- `bin/bole` — Workspace CLI and JSON-RPC 2.0 `stdio` MCP server.
- `bin/bole-shim` — Detached session supervisor keeping KVM MicroVMs alive across `boled` restarts.
- `bin/bole-ring` / `bin/bole-ring-nano` — Go and C99 (`libcrypto`) edge signing utilities.

---

## Quickstart & MCP Server

```bash
# 1. Start the control daemon (writes chmod 600 Bearer token to ~/.aionos/api.token;
#    add --tls-auto when serving non-localhost origins that require an HTTPS Secure Context)
./bin/boled --listen 127.0.0.1:49983
export BOLE_TOKEN="$(cat ~/.aionos/api.token)"

# 2. Enroll an edge signing key, evolve a verified branch, and seal & collapse into Base
./bin/bole-ring enroll --server http://127.0.0.1:49983
./bin/bole evolve --remote http://127.0.0.1:49983 --repo . --branch b1 --rule "go test ./..." -- "go test ./..."
./bin/bole pending --remote http://127.0.0.1:49983 --repo . --proof b1 \
  | ./bin/bole-ring seal --proof - \
  | ./bin/bole collapse --remote http://127.0.0.1:49983 --repo . --branch b1 --seal -
```

Open `http://127.0.0.1:49983/` in a browser to review and sign pending `/v2` proposals via the embedded Ring UI.

To expose `Bole` to an MCP client over JSON-RPC 2.0 `stdio`:

```json
{
  "mcpServers": {
    "bole": {
      "command": "/path/to/bin/bole",
      "args": ["mcp", "--remote", "http://127.0.0.1:49983"],
      "env": { "BOLE_TOKEN": "<token-from-~/.aionos/api.token>" }
    }
  }
}
```

## License

[Apache-2.0](LICENSE)
