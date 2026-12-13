# Agent-sandbox backlog (autonomous window)

Deadline: 2026-12-12 07:00 MSK.

**Product guardrail:** vmcrate is VM-first — GUI desktops, headless VMs
and multi-VM projects. Agent-sandbox WPs are opt-in modes; never gate general
VM lifecycle, mounts, secrets, provisioning or compose on broker/agent work. Ground rules: own solution over VMs, **no new
runtime dependencies**, Codex `gpt-6-luna` executors do the work, lead verifies
every slice with fmt/clippy/tests and commits only green changes.

Source analyses: `docs/research/sbx-opencode-gap.md`,
`docs/research/amazon-strands-box-gap.md`,
`docs/architecture/orchestrator-and-sandboxes.md`.

| WP | Priority | Scope | Main files | Status |
|---|---|---|---|---|
| WP1 | P0 | `run --plan [--json]` side-effect-free resolved plan; persist policy/profile/grant identity; redaction; conflict rules | `cli.rs`, `commands/run.rs`, `run_profile.rs`, `state.rs`, tests | done |
| WP2 | P0 | Host-enforced action policy model: file/command/HTTP host-method-path/MCP decisions, deny by default, wire into provider route + network grants; honest enforcement limits | new `agent_policy.rs`, `network_policy.rs`, `sandbox_broker.rs`, tests | done |
| WP3 | P1 | Declarative agent profile/kit schema + built-in kits; `kits list/show/validate`; `run --kit`; pinned digests, no secrets, fail-closed | `run_profile.rs`, `sandboxes.rs`, new `agent_kit.rs`, `cli.rs`, tests | done |
| WP4 | P1 | Credential-injecting tool gateway: host-side credential, pinned host/method/path, no TLS MITM; narrow HTTP adapter; deny by default | `sandbox_broker.rs`, `network_policy.rs`, new `tool_gateway.rs`, tests | deferred |
| WP5 | P1 | Session ergonomics: `runs list`, `run inspect/export/archive/delete`; provenance, redaction, restart semantics | `commands/run.rs`, `state.rs`, new `session_store.rs`, tests | done |
| WP6 | P2 | Skills and opt-in local memory store: hashed skill dirs, explicit read/write grants, no implicit cross-run memory | new `skills.rs`/`memory.rs`, `commands/run.rs`, tests | done |
| WP7 | P2 | Portability plan: `run --plan --json` portable intent + backend-specific evidence; export/plan only, no cloud adapter | `commands/run.rs`, `run_profile.rs`, docs | done |
| WP8 | P0 | Live egress/broker evidence on the supported Tart path; record commands/results; close or explicitly keep the gate open | `tools/egress-poc`, docs, live run | partial |

Verification gate for every WP: `cargo fmt --all -- --check`,
`cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`;
manual CLI checks for new surface; review diff for secrets/unsafe/extra deps.
