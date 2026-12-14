# AionOS (`Bole` Kernel) Roadmap

## `v0.1.x` — Kernel Hardening & Reference Tooling (Current)

- **Deterministic Core & Isolation**: Harden `Core`, `Gate`, `Box`, `Judge`, `Tree`, `Log`, and `Ring` under continuous Go `-race` suites, crash-recovery matrices, C99 ASan/UBSan checks, and fuzz targets.
- **Automated PR Verification Workflow**: Support multi-branch patch evaluation and regression testing via `Race` and air-gapped `Judge` clean-room runs (`bole mcp` + HTTP `/v2` API) so coding agents can validate untrusted pull requests without host credentials.
- **Aion Sandbox (Reference Runner)**: Zero-credential ephemeral branch runner for coding agents (`Codex CLI` and MCP clients), isolating tool execution and returning only clean-room verified diffs.
- **Aion Guard (Reference Gateway)**: Taint-aware egress control and edge `Ring` approval workflow blocking prompt-injected exfiltration and gating external writes (`git push`, SMTP, SSH).

### Exit Criteria for `v0.1.x`

- Reproducible clean-room verification across both Linux `pivot_root` container and zero-NIC KVM MicroVM drivers.
- Documented threat boundaries, benchmark reproduction steps, and proposal-only MCP client examples.

---

## `v0.2.x` — Protocol & Connector Freeze

- **Stable Interfaces**: Freeze the HTTP `/v2` control API, MCP tool schemas, on-disk hash-chained ledger format, WAL recovery records, and `Ring` signing payload layout.
- **Gate Connector ABI**: Standardize host-side connectors (`observe`, `preview`, `send`, `receipt`) so new external services can be added without modifying kernel invariants.
- **Compatibility Suite**: Ship schema conformance tests that reject breaking wire or ledger changes across minor releases.

---

## `v1.0.0` — Immutable Distro & Public Formal Specification

- **Reproducible OS Image**: Publish deterministic build instructions and checksums for the dual-partition read-only Linux image (`scripts/build-aios-distro.sh`).
- **Public Formal Model**: Publish the standalone state-machine specification and model-checked safety/liveness invariants alongside the `v1.0.0` kernel release.
- **Long-Term Support**: Commit to wire and on-disk compatibility guarantees across `v1.x` releases.
