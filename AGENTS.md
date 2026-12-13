# Repository guidance

## What this repo is

vmcrate is a Rust cross-platform VM orchestrator with a CLI and TUI. Its sibling
repository `../vmicro` (in the same `bewray/` parent) hosts the micro-VM runner.
The `micro` driver shells out to a pinned `vmicro` binary, as described in
`docs/micro/contract.md`.

## Architecture rules

- Keep dependencies layered: `cli` → `commands` → domain (`src/api.rs`) →
  backends behind `src/backends/`. Never skip a layer.
- Keep platform-specific code behind `cfg` seams; see `src/fsx.rs` and
  `src/platform.rs`.
- The drivers are `tart`, `vetu`, `hyperv`, and `micro`. Removed backend names
  must fail closed with a pointer to the vmicro project.

## Conventions

- Fail closed by default. Label evidence precisely: `implemented`,
  `host-probed`, or `live-verified`. Shim tests are never live proof.
- Do not add host mounts or guest-side secrets. `run_token`, `SecretProvider`,
  and `network_policy` are the security baseline; never weaken them in passing.

## Required gate before any commit

Run the full gate on the lead:

```sh
set -o pipefail; cargo fmt --all -- --check && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked
cargo check --locked --target x86_64-pc-windows-msvc --all-targets
```

Executors report exactly what they ran.

## Executor workflow

- Keep tasks small and use explicit file lists. Do not edit files outside the
  task list.
- Do not change public contracts (API, protocol, or exit codes) unless the task
  says so.
- Executors must not run git commands. Never commit a red gate.

## Pointers

- `docs/plan/executor-playbook.md` — task mechanics.
- `docs/support-matrix.md` — as-built platform state.
- `docs/micro/contract.md` — vmicro integration contract.
- `docs/plan/micro-runner-backlog.md` — open work.
