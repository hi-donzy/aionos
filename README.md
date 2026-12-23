# AionOS (`Bole` Kernel)

[![CI](https://github.com/hi-donzy/aionos/actions/workflows/ci.yml/badge.svg)](https://github.com/hi-donzy/aionos/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**AionOS** is a minimal Linux-based operating system for autonomous AI agents, centered on **`Bole`**: a deterministic control kernel written in Go (standard library only; `0` external Go modules, no `go.sum`) and C99, with no model inference on the trust path.

---

## Why AionOS

Autonomous coding agents (such as Codex CLI, Claude Code, and MCP clients) install packages, run shell commands, edit repositories, and call external services. Existing environments force a trade-off between **capability** and **control**:

1. **Approval prompts vs. exposed credentials**: Tight sandboxes and per-command `[y/N]` prompts stall unattended runs and block package installation or service setup; granting full host access (`full-auto` with live credentials) exposes API tokens, SSH keys, and production endpoints to a single bad generation or prompt injection.
2. **Trial-and-error pollution**: Agents solve problems by testing competing approaches, installing temporary toolchains, and failing repeatedly before converging, leaving persistent filesystem and process debris on a mutable host OS.
3. **Unscalable log review & irreversible actions**: Reviewing long unattended runs as raw terminal logs leads to rubber-stamping and risks irreversible external side effects (`git push`, sent emails, remote SSH mutations).

### How `Bole` Resolves This

Instead of restricting what an agent can try mid-run, AionOS separates **reversible exploration** from **irreversible reality** across four stages:

| Stage | What happens | Modules |
| :--- | :--- | :--- |
| **Explore** | Agents run without mid-run prompts inside disposable Copy-on-Write branches (`13.9 ms` `pivot_root` containers or zero-NIC KVM MicroVMs with `43 ms` RAM snapshot freeze and `0 B` resident RAM while suspended), race `N` parallel branches under one shared budget, and hand off across models without resetting budget or taint state. | `Box`, `Core` |
| **Contain** | Real credentials remain exclusively in host `Gate` and are substituted on the wire. Restricted reads raise a monotonic taint watermark that blocks egress to lower-clearance destinations. External writes are staged in an outbox rather than executed live. | `Gate` |
| **Verify** | `Judge` strips transient runtime debris and verifies only the net workspace diff inside an offline clean room. | `Judge`, `Tree` |
| **Commit** | An independent edge key (`Ring`: WebAuthn, CLI, or `18,568 B` C99 signer) signs the rendered diff, taint level, and staged outbox view. The revision commits atomically; each approved external action is dispatched at most once, locking fail-closed on crash rather than retrying. | `Ring`, `Log` |

### Kernel Substrate & System Applications

`Bole` (`v0.1.x`) embeds no prompt heuristics or hardcoded workflows. Its isolation, branching, and attestation primitives—exposed via HTTP `/v2` and proposal-only `bole mcp` (which intentionally excludes signing and commit tools so an agent cannot approve its own changes)—form the substrate for upper-layer AionOS applications:

- **Aion Sandbox** — zero-credential ephemeral branch runner for coding agents (such as Codex CLI and MCP toolchains), supporting unattended multi-branch execution and offline clean-room verification with zero host pollution.
- **Aion Guard** — taint-aware egress firewall and hardware/WebAuthn-backed approval gateway (`Ring`) that blocks prompt-injected data exfiltration and gates irreversible external writes (`git push`, SMTP, SSH, API mutations).

---

## Kernel Architecture

```mermaid
flowchart TB
    Ring["Ring (Edge Key / WebAuthn / CLI)"]

    subgraph Spine["Host Control Spine (Go, 0 External Deps)"]
        Core["Core (Budget / Race / Handoff)"]
        Tree["Tree (Snapshots & WAL)"]
        Log["Log (Hash-Chained Ledger)"]
        Gate["Gate (Credential Vault / Taint / Outbox)"]
    end

    Box["Box (13.9ms pivot_root / Zero-NIC KVM MicroVM)"]
    Judge["Judge (Air-Gapped Clean-Room Verifier)"]
    World["External World (LLM APIs / Git / SMTP / SSH)"]

    Ring -->|"Goal & Seal"| Core
    Core -->|"Proof & Review View"| Ring
    Core -->|"Fork / Freeze / Kill"| Box
    Tree -.->|"Read-Only Base"| Box
    Box <-->|"AF_VSOCK / Proxy (Phantom Keys)"| Gate
    Tree -.->|"Base + Net Diff"| Judge
    Judge -->|"Signed Proof"| Core
    Core -->|"Append"| Log
    Core <-->|"Commit"| Tree
    Core -->|"Release Approved Outbox"| Gate
    Gate <-->|"Real Credentials on Wire"| World
```

| Subsystem | Source | Mechanism |
| :--- | :--- | :--- |
| **`Ring`** | `internal/ring`, `guest/ring-nano` | Edge Ed25519 / WebAuthn signing over canonical diff, taint level, and staged outbox view |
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

Reproduce the Go benchmarks, C99 signer size and self-test, and clean-room backend readiness checks with [`./scripts/bench.sh`](scripts/bench.sh).

---

## Build & Test

Requirements: Go `1.27+`, C99 compiler (`gcc` or `clang`), OpenSSL 3 development headers (`libssl-dev` / `-lcrypto`), and Linux kernel `>= 5.15`.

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

- `bin/boled` — Headless control daemon (HTTP `/v2/*` API, `AF_VSOCK` egress proxy, and loopback LLM Gate proxy).
- `bin/bole` — Workspace CLI and JSON-RPC 2.0 `stdio` MCP server.
- `bin/bole-shim` — Detached session supervisor keeping KVM MicroVMs alive across `boled` restarts.
- `bin/bole-ring` / `bin/bole-ring-nano` — Go and C99 (`libcrypto`) edge signing utilities; require interactive `/dev/tty` `YES` confirmation over the canonical review view by default (`--non-interactive-unsafe` for automated harness runs only).

---

## Quickstart & MCP Server

```bash
# 1. Start the control daemon (writes chmod 600 Bearer token to ~/.aionos/api.token;
#    add --tls-auto when serving non-localhost origins that require an HTTPS Secure Context)
./bin/boled --listen 127.0.0.1:49983
export BOLE_TOKEN="$(cat ~/.aionos/api.token)"

# 2. Enroll an edge signing key, evolve a verified branch, and seal & collapse into Base
#    (`bole-ring seal` prompts for interactive `/dev/tty` `YES` confirmation by default;
#    pass `--non-interactive-unsafe` only in automated harness runs.)
./bin/bole-ring enroll --server http://127.0.0.1:49983
./bin/bole evolve --remote http://127.0.0.1:49983 --repo . --branch b1 --rule "go test ./..." -- "go test ./..."
./bin/bole pending --remote http://127.0.0.1:49983 --repo . --proof b1 \
  | ./bin/bole-ring seal --proof - \
  | ./bin/bole collapse --remote http://127.0.0.1:49983 --repo . --branch b1 --seal -
```

### Headless Daemon Capabilities

- **Durable Ring Pairing (`--rings-file`)**: Persists enrolled Ring identities to a `0600` store across `boled` restarts.
- **Split Admin / Agent Auth (`--agent-token-file`)**: Separates full Admin authority from a fail-closed read/propose Agent token (`GET /v2/branches`, `GET /v2/diff`, `POST /v2/evolve`, `POST /v2/race`, `POST /v2/compose`, `POST /v2/handoff`, `POST /v2/discard`, `POST /v2/verify`, `POST /v2/gate/observe`, `POST /v2/gate/stage`). `POST /v2/verify` re-verifies live branches after staging Gate drafts.
- **Per-Box Taint & Egress Telemetry (`GET /v2/gate/events`)**: Session-scoped taint attribution across concurrent boxes with a bounded, secret-free audit ring.
- **Declarative Host-Vault Connectors & Outbox Control**: Policy-declared `git`, `ssh`, and `email` connectors with `${ENV_VAR}` secret resolution (`0600` policy permission enforcement), redacted read-only `GET /v2/gate/connectors` and `GET /v2/gate/outbox` (covering both Gate drafts and staged proxy writes across Container and MicroVM drivers), and idempotent admin-only `POST /v2/gate/dispatch` for `PENDING` obligations.
- **Loopback Phantom-Key LLM Proxy (`--gate-listen`)**: Terminates agent LLM API requests on loopback and substitutes real credentials on the wire inside `Gate`.
- **Branch Inspection (`GET /v2/branches`, `GET /v2/diff`)**: Reports live branch progress and digest-verified unified diffs; `.git` and worktree metadata are excluded from the workspace nullspace.
- **Automatic TLS Renewal (`--tls-auto`)**: Renews self-signed daemon certificates automatically before expiry.
- **Fork-Revision Binding & Pinned-Base Rule Evaluation (`v0.1.4`)**: Branches bind their parent Base revision and hash, rejecting stale proposals with `BASE_MOVED`; clean-room rules can re-overlay pinned Base paths via `pinned_base_paths`.
- **Crash-Hardened WAL & Ledger Durability (`v0.1.4`)**: WAL and ledger writes `fsync` directory ancestry and fence ambiguous partial appends until reconciliation truncates back to the last durable offset.
- **Durable Goal Budget & Deadline Replay (`v0.1.4`)**: Goal budget accounts and immutable deadlines persist in the Log v4 schema and replay across daemon restarts.
- **Ephemeral Gate Proxy Sessions (`v0.1.5`)**: `POST` / `DELETE /v2/gate/sessions` create and tear down isolated Gate proxy sessions for external processes, tracking taint and attributing `Gate` events to each session; `AgentToken`-compatible.
- **AgentToken Read-Only Handoff (`v0.1.5`)**: `GET /v2/handoff` is available to the read-only Agent token with a bounded `clearance` parameter.
- **Zero-Key Host-Vault `github` & `webhook` Connectors (`v0.1.5`)**: `github` and `webhook` HTTPS connectors in `internal/gate`, `policy.json`, and `/v2/gate/connectors` enforce strict HTTPS with SSRF and redirect defenses, support read-only `Observe` with taint watermarking, and `Send` through Point-A obligations with receipt tracking.

External clients such as standalone `aion-sandbox` and `aion-guard` connect to `boled` over the `/v2/*` HTTP API.

To expose `Bole` to an MCP client over JSON-RPC 2.0 `stdio` (10 proposal-only tools including `bole_gate_observe` and `bole_gate_stage`), give the client the restricted Agent token from `boled --agent-token-file` — not the Admin token exported as `BOLE_TOKEN` in step 1 above. When connecting to a `boled --tls-auto` HTTPS endpoint, also set `BOLE_CA_CERT` (or rely on automatic `~/.aionos/tls.crt` discovery):

```json
{
  "mcpServers": {
    "bole": {
      "command": "/path/to/bin/bole",
      "args": ["mcp", "--remote", "https://127.0.0.1:49983"],
      "env": {
        "BOLE_TOKEN": "<restricted-agent-token>",
        "BOLE_CA_CERT": "/path/to/tls.crt"
      }
    }
  }
}
```

For **Codex CLI** (`~/.codex/config.toml`, forwarding the restricted Agent token and CA path from the shell environment):

```toml
[mcp_servers.bole]
command = "/path/to/bin/bole"
args = ["mcp", "--remote", "https://127.0.0.1:49983"]
env_vars = ["BOLE_TOKEN", "BOLE_CA_CERT"]
```

See [`examples/mcp/README.md`](examples/mcp/README.md) for proposal-only `Claude Code` and `Codex CLI` configurations and the trust boundary.

## License

[Apache-2.0](LICENSE)
