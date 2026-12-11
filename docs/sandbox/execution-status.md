# Agent sandbox phase execution status

**Snapshot:** 2026-12-11, after the journal and host-store source freeze and final local validation pass.
**Scope:** records completed Phase 0 design evidence and bounded Phase 1 lifecycle, SSH, lock, journal, store-guard, and read-only doctor work. It does not claim crash reconciliation, a complete agent sandbox, safe-beta enforcement, or live hypervisor support.

## Phase 0 disposition

- The architecture baseline, CLI contract proposal, threat model, and decision register document the existing system, proposed workflow, and explicit open decisions. The `run`/`attach`/workspace/port commands remain proposals; none is implemented by this work.
- The Tart egress assessment is **BLOCKED for safe beta**. Documentation and read-only local CLI inspection identify candidate host choke points (`--net-fd` and Softnet), but no disposable VM or guest-root bypass test was run. There is no proof of complete IPv4/IPv6/protocol coverage or fail-closed policy lifecycle.
- OpenVMM remains a disabled/fail-closed prototype. Candidate Tart networking flags do not constitute an implemented security policy.

## Phase 1 implementation state

| Area | Implemented in this worktree | Remaining limits |
|---|---|---|
| Managed SSH command transport (P1-01/P1-06) | `exec` encodes a non-empty argument vector as one POSIX-quoted remote command; empty-vector behavior is retained. Managed direct-IP SSH uses `-F none`, the vmcrate identity and per-VM known-host file, disables global known-host files, agent/X11 forwarding, and identity-agent use. `ssh -G` is checked against an adversarial user config. | POSIX remote shell required; NUL is unrepresentable. Tests use a local POSIX parser and fake SSH recorder, not a live SSH server, guest argv helper, host-key first-use exchange, or changed-key live test. Manual alias SSH still uses ordinary OpenSSH config. |
| Lifecycle stop/removal (P1-02/P1-05) | Checked status parsing distinguishes malformed, absent, unknown, and backend errors. `stop` bounds status/stop subprocesses and polling. `rm` carries one `VMCRATE_RM_TIMEOUT_SECONDS` deadline (default 60; range 1–86400) across checked status, stop, delete, and post-delete verification; timed-out child process groups are killed. Metadata, mounts, PID marker, and pinned host trust are retained when stop/delete/verification fails, including when the VM was already stopped. A checked absent entry with local metadata permits explicit idempotent cleanup; absent backend and local metadata remains a not-found error. | OS `ps`/`kill` helpers and filesystem cleanup are outside the backend-operation deadline. There is no general cancellation/recovery protocol or real hypervisor run evidence. |
| Start preflight (P1-03) | Checked backend status runs before resource updates and sanitized-copy refresh. Only confirmed stopped state proceeds; running, missing, malformed, error, and unexpected states fail before those mutations. The query uses `VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS` (default 30; range 1–86400). Existing start/IP-wait behavior is retained. | Start still waits for IP, not SSH/toolchain/agent readiness. |
| Operation journal and read-only doctor (P1 recovery seed) | Named `create`, `start`, `stop`, `restart`, and `rm` dispatches write a private per-operation record after operation-lock acquisition and before backend dispatch, then record the CLI return category. `doctor --name NAME` reads only that VM's bounded journal and performs the existing checked backend query. It reports backend result separately from `clean`, `unfinished_intent_observed`, `invalid`, or `unavailable` journal status; pending intent can be active or interrupted. | This is command-return history and point-in-time observation, not VM-state proof or reconciliation. Only five named CLI commands are covered; Compose internals and other mutation paths are not. Clean means no unfinished record was observed, not that all mutations converged. No all-VM scan, auto-cleanup, PID ownership proof, marking interrupted, or repair. External writers can bypass the journal. |
| Operation locks (P1-04 foundation) | Cross-process advisory global shared/exclusive admission followed by sorted per-VM locks. The dispatcher gates create/build/pull, selected lifecycle operations, mount changes, Docker forward changes, managed network pairs, and selected Compose bulk operations. Lock timeout is bounded; lock files are private and persistent. | This is a partial cooperative gate, not complete lifecycle serialization. `init`, key installation, secrets, OAuth, provisioning, arbitrary/Compose `exec`, and other uncovered mutations can overlap lifecycle work. `rm` holds its lock through a bounded confirmation prompt (`VMCRATE_CONFIRM_TIMEOUT_SECONDS`, default 60; range 1–3600); Compose owner duration is unbounded. Direct Tart invocations are outside the locks. There is no crash/reboot reconcile protocol. |
| Secret and OAuth store guards | Secret writes, removals, and listings, plus OAuth reads/writes/migration/removal/provider listing, use short per-store cross-process locks. OAuth snapshots have authorization IDs and revisions; a persistent single-owner refresh claim is written before HTTP, with no lock held over provider requests. Refresh completion uses compare-and-swap; claims have no automatic takeover. | These locks do not serialize guest delivery or lifecycle mutations; secret push reads and copies files after the host-store lock is released. A crash with a refresh claim blocks refresh until logout/login. Login browser flows use last-completion-wins and are not canceled by logout. Logout guarantees local removal only; provider revocation is best effort, and provider token-family effects remain provider-specific. Guest copies can remain stale. |

The specific command matrix is documented in [operation locks](operation-locks.md). The lifecycle semantics and deadlines are in the [lifecycle contract](lifecycle-contract.md), and the SSH behavior is in the [managed transport contract](ssh-transport.md). The Phase 0 source observations in [architecture baseline](architecture-baseline.md) are explicitly historical and should not be read as the post-P1 implementation state.

## Validation evidence

After source changes were frozen, the following commands completed successfully on this host:

| Command | Result |
|---|---|
| `cargo test --locked` | 337 tests passed excluding the gated E2E: 199 library unit, 87 CLI, 3 confirmation, 10 doctor, 13 lifecycle, 3 journal, 3 operation-lock, 16 security, 1 SSH transport, and 2 store-concurrency tests. Cargo also reports the single E2E harness test as passed after it returned immediately because `VMCRATE_E2E=1` was not set, for 338 harness test results total. No Tart VM was started. |
| `cargo fmt --all -- --check` | Passed. |
| `cargo clippy --all-targets --locked -- -D warnings` | Passed after a scoped OAuth needless-borrow fix; final output is in `cargo-clippy-final.log`. |
| `cargo build --release --locked` | Passed. |

Full output for this freeze is retained in `target/sandbox-journal-store-validation-20261211-01/` (`cargo-test.log`, `cargo-fmt.log`, the initial `cargo-clippy.log`, final `cargo-clippy-final.log`, and `cargo-build-release.log`). The initial Clippy diagnostic is preserved; its scoped lint was fixed and the final check passed. Earlier validation logs in `target/` were left intact. Process-lock and store-concurrency tests use real child processes; lifecycle, journal dispatch, doctor, confirmation, and backend interactions use test shims. No live Tart, disposable guest, SSH daemon, or network-enforcement validation was run.

## Workspace and generated evidence

All pre-existing user changes were preserved. No commit, tag, push, publish, or RC archive replacement was performed. The repository's implementation plan records that no OpenWiki maintenance configuration or completed-run record is available; generated `openwiki/` pages were not hand-edited or regenerated. Refresh them only through the repository's documented maintenance workflow when one is available.

## Deferred roadmap

P2+ work remains proposal-only: agent `run`/`attach`, durable sessions, private workspace snapshot/diff/apply, private guest Docker, and explicit port publishing. Safe beta remains blocked on actual host-enforced egress and credential-broker evidence, along with independent security review and supported-matrix validation.
