# Agent-sandbox progress — autonomous window

Window: 2026-12-12 02:51–07:00 MSK. All feature work was implemented by Codex
`gpt-6-luna` executors; the lead reviewed diffs, sent fix rounds, ran the full
suite and the live E2E, and committed only green slices. No new runtime
dependencies were added.

## Landed

| WP | Commit | What |
|---|---|---|
| WP1 | `b8ae099` | `run --plan [--json]` side-effect-free resolved plan; profile/policy/kit/workspace identity persisted; `evidence: unverified`. |
| WP2 | `623c206` | Deny-by-default JSON agent policy; HTTP host/method/path enforced for the fixed provider route before VM creation; deny-over-denies precedence; declared-only file/command/MCP and unwired network rules rejected. |
| WP3 | `f94aab6` | Built-in `codex`, `opencode`, `codex-local` kits; `kits list/show`; `run --kit`; plans and actual VM creation share kit resources. |
| WP5 | `3ee2be4` | `runs list/inspect/export/archive/delete`; redacted provenance, 0600 export, record-only delete with live-VM guard. |
| WP6 | `b4433fe` | Built-in `code-review`/`test-runner` skills; hashes; `run --skill`; private guest delivery before agent start. |
| WP7 | `55626d9` | Portable run-plan section: agent/kit/profile identity, image/policy/skill hashes, workspace fingerprint, required capabilities, unverified backend evidence. |

## Verification

- `cargo fmt --all -- --check` — pass.
- `cargo clippy --all-targets --locked -- -D warnings` — pass.
- `cargo test --locked` — 435 tests pass.
- Live Tart E2E (`VMCRATE_E2E=1 cargo test --locked --test e2e`) — pass after
  fixing the test's own shell quoting.

## Open / deferred

- **WP4 tool gateway**: not implemented. Host-side credential injection for
  arbitrary tools needs a guest-visible request protocol and TLS termination;
  doing it without new dependencies was out of scope for this window. The
  provider route already keeps the model key host-side.
- **WP7 portability**: landed as a portable plan contract (`run --plan --json`);
  there is still no cloud adapter or move operation.
- **WP8 broker live proof**: lifecycle E2E is green, but the live broker
  grant/revoke evidence on the Tart path remains open. Do not claim a verified
  safe profile until it passes.
- **WP6 memory**: skills only; no implicit cross-run memory store.
