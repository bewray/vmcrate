# Executor playbook (two-track window)

Rules for executor sessions (cheap models) working tasks from
`docs/plan/two-track-backlog.md`. The architect is read-only; executors
do all code changes. Lead reviews and commits only green changes.

## Ground rules

1. **One task = one focus.** Work only the single backlog item you were
   assigned. Do not "improve" neighboring code.
2. **Touch only listed files.** If a change outside the task's file list
   seems required, stop and report it instead of expanding scope.
3. **No new runtime dependencies** without an explicit instruction in the
   task. No `unsafe` without justification in a comment.
4. **Fail-closed by default.** Anything unimplemented or unverified must
   bail with a clear error (see `src/backends/mod.rs::BackendKind::select`
   and `src/backends/openvmm.rs` for the house pattern). Never silently
   degrade a gate.
5. **Evidence honesty.** Shim tests are never live proof. Label state as
   `implemented` / `host-probed` / `live-verified` exactly as the
   existing docs do (`docs/support-matrix.md`).
6. **No public contract changes** (CLI flags, `Backend` trait shape,
   persisted state format) unless the task says so.

## Per-task workflow

1. Read the task row in `two-track-backlog.md`, the referenced design doc
   (ADR / `docs/migration/openvmm/*` / `docs/architecture/*`), and the
   listed source files before editing.
2. Follow existing patterns: bounded subprocess via `run_bounded` /
   `run_bounded_input`, shims in `tests/` that log argv and simulate
   failures with `FAKE_*` env vars, error strings via existing i18n/error
   helpers.
3. Gate before you claim done — all three must pass:

   ```sh
   cargo fmt --all -- --check
   cargo clippy --all-targets --locked -- -D warnings
   cargo test --locked
   ```

4. Review your own diff for secrets, `unwrap()` in new code paths, extra
   deps, and leftover debug output.
5. Report: files changed, tests added, gate result (paste the tail of the
   failing command if red), open questions. Do NOT commit — the lead
   commits.

## Conventions pointers

- Layering and dependency rule: `ARCHITECTURE.md`.
- Testing philosophy: `wiki/testing.md`, `docs/project-conventions.md`.
- Shim-test patterns: `tests/common/mod.rs` and existing fakes for
  tart/vetu/ssh.
- Migration design docs are the spec: read them before writing the
  adapter.
