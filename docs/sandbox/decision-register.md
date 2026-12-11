# Agent sandbox decision and gap register

**Status:** proposal register for architecture review, based on repository source and plan at 2026-12-11. “Accepted fact” means an existing constraint or implementation fact; “Accepted design” means the architect approved a proposed direction, not that the property is proved in runtime. No entry certifies a new sandbox architecture. Proposed decisions require architect acceptance. Blocked items need evidence or an explicit scope decision.

See [threat model](threat-model.md), [managed SSH transport contract](ssh-transport.md), [architecture baseline](architecture-baseline.md), [CLI contract](cli-contract.md), and [Tart egress feasibility](tart-egress-feasibility.md). The phase checklist is [agent-sandbox-plan.ru.md](../agent-sandbox-plan.ru.md).

## Register

| ID | Status | Decision / gap | Evidence or acceptance needed |
|---|---|---|---|
| D-01 | Accepted current constraint | Existing Tart and Vetu workflows, metadata, backend routing and CLI must remain compatible; backend capability is checked before unsupported feature mutation. | Project conventions and plan invariants. Preserve host OS, guest OS, backend and workload profile as separate axes. |
| D-02 | Accepted current constraint | Agent workflow is staged: functional alpha for trusted workloads; separate safe-beta gate for host-enforced egress and brokered credentials. | Plan milestone gates. Alpha must not claim malicious-root resistance or exfiltration prevention. |
| D-03 | Accepted current fact | `docker enable` is explicit opt-in and host Docker socket forwarding grants daemon authority, commonly root-equivalent; it is not a private guest engine. | [Docker completion report](../docker-completion-report.md); exclude this mode from constrained/untrusted agent profile. |
| D-04 | Accepted current fact | OAuth refresh credentials remain on host in the existing OAuth store, but `oauth push` delivers an access token to the guest through the ordinary secret path. | `src/commands/oauth.rs:175-219`, `src/secrets.rs:121-177`. Direct mode remains direct credential disclosure. |
| D-05 | Accepted design | Direct-IP vmcrate SSH calls use an isolated explicit OpenSSH profile (`-F none`, selected identity and pinned host key; agent/X11 forwarding disabled). Manual `ssh <managed-alias>` continues to use the user's normal SSH config lookup. | Architect accepted this split. Implementation is in `src/ssh.rs`; targeted `ssh -G` inspection with hostile controlled user config passed. This does not prove a live guest connection. |
| D-06 | Accepted design | `exec` encodes non-empty argv as one POSIX single-quoted remote command; empty-command behavior is preserved; intentional shell syntax remains explicit through `sh -c`. | Architect accepted this encoding. POSIX-shell parser round-trip and fake-SSH capture passed. A live SSH server/guest argv echo was not run; do not describe this as live transport proof. |
| D-07 | Proposed | Safe-beta egress uses a host-controlled enforcement point; guest firewall/proxy/iptables cannot be accepted as enforcement. | [Tart feasibility](tart-egress-feasibility.md) must determine whether selected Tart networking exposes a controllable choke point and provide root-bypass evidence. If not, defer beta or require a distinct gateway transport/backend. |
| D-08 | Proposed | Credential brokering is API-aware and provider-specific, not universal HTTPS interception. | Enumerate provider/API flows and deny unsupported protocols, pinning/mTLS/custom trust store cases. Scope identity, API method/resource, expiry, revocation, per-sandbox rate/budget/quota, and secret-free audit. |
| D-09 | Proposed | Host workspace is copied privately; host checkout is changed only by an explicit reviewed apply operation. | CLI/workspace contract must define source snapshot, dirty/untracked/ignored files, hook/script avoidance, symlink/path policy, diff provenance and concurrent-edit conflict handling. |
| D-10 | Accepted design | No host Docker socket in the constrained agent profile; a future private Docker daemon lives in the Linux guest and remains distinct from existing host `docker enable`. | Architect accepted this trust-mode split. Legacy host socket behavior remains explicit opt-in. Private daemon implementation, storage and readiness criteria are still future work. |
| D-11 | Partial; full gate blocked | Lifecycle correctness and recoverable durable state are prerequisites for composing create/start/stop/rm into `run`. | P1 checks start status before resource/sanitized-state mutation, confirms stop before deleting state, and bounds `rm` status, stop/poll, delete, and post-delete verification. Named `create`, `start`, `stop`, `restart`, and `rm` CLI dispatches now write operation intent after lock acquisition and before dispatch, then record the command return category. `doctor --name` observes the named VM's journal and checked backend status without repair; prepared intent can be active or interrupted, and finalized command results do not prove VM state. Remaining gaps include uncovered mutation paths, incomplete lifecycle lock coverage, external writers, no crash/reboot reconciliation, and no real-hypervisor evidence. See [journal contract](journal-contract.md), [recovery contract](recovery-contract.md), P1-02–P1-05, and [execution status](execution-status.md). |
| D-12 | Blocked | Safe-beta status cannot be assigned to Tart until host egress bypass testing passes on the actual supported host/backend path. | Gate 0. A mock policy test or guest firewall configuration is insufficient. |
| D-13 | Blocked | Credential broker scope, supported providers, operation limits, and residual data exposure are undecided. | Architect chooses initial provider set and budget semantics after broker/API feasibility. No broad token or arbitrary HTTP proxy should be assumed. |
| D-14 | Accepted design; CLI details blocked | The new `run` workflow is additive and reuses an existing sandbox only when its identity matches; it must not change legacy `start` semantics. | Architect accepted additive `run` and explicit matching-identity reuse. Exact public spelling/flags, `attach`, workspace, port, exit/cancel behavior and workspace capture rules still require CLI/architecture acceptance. |
| D-15 | Blocked | Guest root-to-host isolation assumptions and supported platform/backend matrix are not proven by current evidence. | Live target matrix and independent threat-model review; distinguish Tart/vetu, host OS, guest OS and capability. |
| D-16 | Accepted design | Initial target is macOS ARM64 host + Tart + Linux ARM64 guest + OpenCode; preserve current Tart/Vetu and `start` behavior. | Architect accepted as a target, not as verified support. Live admission and safe-beta gates remain open. |
| D-17 | Accepted design; partial implementation | Shared lifecycle locking uses global admission before per-VM locks in stable sorted order; bulk operations begin with the coarse global lock. | The foundation and current command gate are implemented as documented in [operation locks](operation-locks.md), with real child-process contention tests. P1-04 remains open for uncovered mutations, bounded owner duration, external coordination, and crash/reboot reconciliation; this is not complete lifecycle isolation. |
| D-18 | Accepted design; partial implementation | The operation journal records selected command dispatch and return outcomes; doctor reports observations only. | Journal covers named `create`, `start`, `stop`, `restart`, and `rm` dispatches. `prepared` means no return was recorded, not proof of interruption; a clean observation means no unfinished valid record was observed, not VM convergence or complete mutation coverage. No automatic cleanup, interruption marking, all-VM scan, or crash/reboot reconciliation. See [journal contract](journal-contract.md) and [recovery contract](recovery-contract.md). |
| D-19 | Accepted design; partial implementation | Host secret and OAuth file operations use short per-store locks; OAuth refresh uses authorization ID/revision compare-and-swap and a persistent single-owner claim without holding locks over provider HTTP. | Claims have no automatic TTL takeover; interrupted claims require logout/login. Browser logins use last-completion-wins and are not canceled by logout. Logout's guarantee is local removal; provider revocation remains best effort and token-family behavior is provider-specific. Guest delivery is outside the store transaction. See [store locks](store-locks.md) and [execution status](execution-status.md). |

## Bounded P1 task specifications

These are task contracts, not standing code authorization. P1-01, P1-02, P1-03, P1-05, and the initial P1-04 lock foundation were separately authorized and implemented in this worktree; P1-06 was separately authorized and implemented for the managed direct-IP control path. Their narrow checks and limits are recorded below and in [execution status](execution-status.md). Remaining work requires explicit ownership. Acceptance tests for a future task are not runtime evidence for other tasks.

### P1-01 — SSH remote argv protocol

**Candidate ownership:** `src/ssh.rs` plus the narrowly required caller in `src/commands/remote.rs` and dedicated tests; avoid unrelated SSH flow changes.

**Contract:** define a guest command transport that preserves an arbitrary argv vector end-to-end without shell concatenation ambiguity. Keep shell scripts a separately named/explicit mode with deliberate encoding. Preserve the existing empty-command behavior only if the compatibility review confirms it.

**Acceptance:** use a real local SSH server or disposable guest and an argv echo helper. Round-trip spaces, single/double quotes, `$`, backslashes, newline, Unicode, empty argument, and leading `-`; assert exact count/bytes and exit status. A fake SSH shim that receives the same local argv is not sufficient. Verify malformed encoding fails closed. Document any transport/platform limits.

**Current implementation evidence:** remote command construction and the isolated SSH profile are implemented in `src/ssh.rs` and `src/commands/remote.rs`; `tests/ssh_transport.rs` captures the outgoing single remote argument and parses it with local POSIX `sh`, then inspects OpenSSH effective config. This is a mock plus local parser check, not the real SSH-server acceptance above. No live SSH server/guest was used.

**Dependencies/open question:** select protocol (for example, a small stdin-framed guest helper versus rigorously validated OpenSSH quoting) before implementation; do not prescribe a shell string as an argv protocol.

### P1-02 — confirmed stop and safe removal

**Candidate ownership:** lifecycle/backend stop path, with tests against the existing backend abstraction; split from state-lock work.

**Contract:** stop returns success only after an authoritative stopped status or documented reliable confirmation; timeout/backend error retains metadata, pinned host key, and reconciliation evidence. Removal deletes state only after confirmed backend removal. Repeated stop/remove is safe and reports uncertain state distinctly.

**Acceptance:** adapter-level transition coverage for running, stopped, timeout, backend error, unknown/unreachable status, delete failure, and retry. Live Tart check is a separately labeled evidence item; mock coverage is not live proof.

### P1-03 — start preflight and idempotent resources

**Candidate ownership:** `src/commands/start.rs` and restart caller only after lifecycle contract is settled.

**Contract:** validate backend/capability and authoritative running state before resource mutation or sanitized workspace sync. A repeated start must not create duplicate forwards, sockets or process records. Legacy `start` keeps its documented IP-readiness meaning; don't silently redefine readiness as agent-ready.

**Acceptance:** prove no side effects occur for running VM, invalid metadata, missing key, SSH timeout, and resource conflict; prove cleanup/retry behavior for partial launch. Record mock/live distinction. Keep failure result distinct from “no IP yet” where API supports it.

### P1-04 — state serialization and crash recovery

**Candidate ownership:** `src/state.rs`, `src/config.rs`, and isolated state tests; coordinate lock graph before edits.

**Contract:** specify atomic schema migration and interprocess locking. Lock order is global config/runtime lock, then per-VM locks in stable sorted ID order; avoid recursive acquisition in composition and never hold lifecycle locks over an interactive session. Recovery must preserve unknown resources rather than silently delete them.

**Acceptance:** multi-process contention for start/stop/rm/run; lock stale/recovery semantics; crashes around temp write, fsync, rename and multi-record updates; backward-compatible state reads; partial metadata; deterministic deadlock-free ordered VM locking. Atomic rename alone does not make a multi-file state transition atomic.

### P1-05 — bounded cancellation and cleanup

**Candidate ownership:** run/session orchestration and lifecycle signal path after process/session ownership contract.

**Contract:** SIGINT/SIGTERM, deadlines and parent death produce bounded cleanup; cleanup failure is observable and persisted. Distinguish `error`, `unknown` and unreachable health; do not report an attached/healthy session based on stale PID or IP alone.

**Acceptance:** injected timeout/failure at create, bootstrap, SSH, agent start and teardown; signal paths and parent death; prove no untracked VM, process or forward is silently reported clean. Include retry/reconcile semantics.

### P1-06 — isolated managed SSH control transport

**Candidate ownership:** `src/ssh.rs`, `src/sshconfig.rs`, agent-control call sites, and dedicated tests. Keep interactive `vmcrate ssh` behavior separate until compatibility is accepted.

**Contract:** agent-control SSH must use an explicit isolated configuration (`-F none` or supported equivalent after OpenSSH/platform review) and explicit safe options. Disable agent forwarding, X11 forwarding, and inherited local/remote/dynamic forwarding unless a specific reviewed feature requires one. Preserve per-VM known-host pinning and identity selection. User-facing interactive alias shortcuts may continue to read the managed/user config; do not claim those invocations are isolated.

**Acceptance:** run a test SSH config that attempts `ProxyCommand`, `ProxyJump`, `ForwardAgent`, `ForwardX11`, and unsolicited forwards; assert the managed control process neither executes nor inherits them. Inspect effective configuration with supported OpenSSH, verify first-use host-key pin and changed-key rejection, and verify only explicitly requested transport forwards work. Test the interactive compatibility path separately. Confirm the option spelling on every supported SSH implementation before relying on it.

### P1-07 — independent security/lifecycle review

**Owner:** read-only reviewer after P1-01 through P1-06 evidence is available.

**Contract:** review argv, config isolation, lock graph, stop confirmation, start ordering, cancellation and evidence labels. Return findings with source/test references; no edits. Each finding becomes a separately owned task.

## Acceptance proposals for architect

1. Accept the two-tier wording and explicitly forbid safe-beta claims until D-12 and broker gates are evidenced.
2. Accept API-aware, provider-specific broker design and reject universal MITM as the default design assumption.
3. Accept no host Docker socket in the constrained agent profile while keeping existing opt-in behavior intact.
4. Accept the separation between interactive SSH compatibility and isolated managed agent control transport.
5. Assign P1-01..06 only after architecture baseline and CLI/transport contracts settle their interfaces; specifically decide whether argv transport needs a guest helper before source ownership is granted.
