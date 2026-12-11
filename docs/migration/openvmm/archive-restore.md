# Baseline preservation and restore plan

This audit was performed against the preserved copy at `tartctl-openvmm-work/legacy`; it is the user's dirty working tree snapshot, not a pristine checkout. The original repository remains at HEAD `ac098769bfc012da37f47ecacc2d7314972e15ab`, branch `feature/platform-layer-ci`. Its working tree had edits to CI, contributor/user docs, Cargo.lock, README files, API/backend/CLI/config/platform/state/security/SSH/network/commands, and tests; untracked content included `AGENTS.md`, `docs/`, `openwiki/`, `wiki/`, and `src/commands/docker.rs`.

The coordinating agent created a Git archive of the tracked baseline at `archive/tart-runtime`, and a separate `feat/openvmm-runtime` worktree at `/Users/zvladimir/Dev/Infra/tartctl-openvmm-work/integration`, overlaying the 119 nonignored baseline files. Recovery evidence is outside the source tree:

- `/Users/zvladimir/Dev/Infra/tartctl-openvmm-work/baseline-manifest.json` — SHA256 manifest.
- `/Users/zvladimir/Dev/Infra/tartctl-openvmm-work/baseline-status.txt` — captured original status.
- `/Users/zvladimir/Dev/Infra/tartctl-openvmm-work/baseline-tracked.patch` — tracked working changes.
- `/Users/zvladimir/Dev/Infra/tartctl-openvmm-work/legacy` — preserved dirty snapshot used for this audit.

Restore/review procedure: retain the archive branch as the tracked HEAD reference; compare the integration worktree to the manifest and tracked patch before restoring selected user edits. Use the status record to account for untracked material and copy only explicitly needed artifacts from the preserved snapshot. Do not reset or overlay the original working tree. No commit was created by this audit. Ignored directories in the original were left untouched and were not backed up; they are not covered by the manifest or restore procedure. Audit-generated `target/` output and these two report files are additional to the preserved snapshot.

Baseline validation: `cargo test --lib` in the preserved snapshot passed, 145 passed / 0 failed / 0 ignored. Full output: `/tmp/tartctl-openvmm-legacy-cargo-test-lib.log`.
