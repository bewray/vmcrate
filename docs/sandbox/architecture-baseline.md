# Agent sandbox architecture baseline

**Status:** Historical Phase 0 source baseline and proposal, captured before the P1 lifecycle/SSH/lock implementation recorded in [execution status](execution-status.md). The operation rows below describe that baseline, not current post-P1 behavior. See the [lifecycle contract](lifecycle-contract.md), [managed SSH transport](ssh-transport.md), and [operation lock foundation](operation-locks.md) for implemented changes and limits. Proposed agent workflow behavior remains unimplemented.

**Source snapshot:** repository working tree inspected 2026-12-11. Existing working-tree edits were present and treated as authoritative for this inspection; no source files were changed.

## Scope and axes

Keep these dimensions independent in state, preflight, diagnostics, and support claims:

| Dimension | Meaning | Current example / proposed MVP |
|---|---|---|
| Host | OS and architecture running vmcrate | macOS ARM64 (target proposal; not live-verified here) |
| VM backend | Hypervisor/runtime adapter | Full-VM tracks: Tart (macOS), Vetu (Linux), Hyper-V (Windows); microVM runtime is separate `vmicro`, consumed as a pinned binary |
| Guest | OS and architecture inside the VM | Linux ARM64 proposed; guest OS is not inferred solely from host OS |
| Workload | Toolchain and process profile | OpenCode first; Codex/Claude later; not a backend |
| Capability | Specific operation required | Linux guest, headless run, mounts, port forwarding, network enforcement, etc.; validate against host × backend × guest before side effects |

Existing `api::guest_supported` and `api::validate_features` perform some backend feature gates. Do not infer that a passing guest check proves support for a new capability such as private workspaces, port forwarding, egress control, or agent sessions. The capability matrix for those operations remains to be designed and verified.

## Observed current lifecycle

The existing state model is a set of files under the configured state directory, not a persisted sandbox/session state machine:

- `<name>.conf` stores VM facts/configuration, including `BACKEND`, `BASE_IMAGE`, `OS`, SSH credentials, and resources. `write_conf` uses an atomic file replacement with mode `0600`; there is no transaction across the backend and all state files.
- `<name>.mounts` stores mount entries; `<name>.pid` stores the detached Tart process PID; `logs/<name>.log` stores runtime output. These files do not encode agent/workspace/session lifecycle.
- `State::set_conf_key` is read-modify-write but has no inter-process lock. Atomic replacement of one file does not make concurrent read-modify-write safe. No global/per-VM lock or general reconciliation protocol was found in the inspected implementation.
- Backend status is queried through the adapter (`vm_state`, `vm_running`, `vm_ip`). An IP lease alone is not proof that SSH authentication, provisioning, toolchain, or an agent is ready.

Observed transitions and failure implications:

| Operation | Existing sequence and observable state | Failure/compatibility fact |
|---|---|---|
| `create NAME` | Validate guest/backend and requested features; parse/check mounts; optionally pull image; reject existing backend VM; clone; attempt disk sizing; write `.conf` and empty `.mounts`; add mounts. | A failure after clone but before all metadata/mount work can leave a backend VM without complete vmcrate metadata. Disk-size failure is a warning. It is not idempotent: an existing VM name is an error. |
| `start NAME` | Read recorded backend/config; validate guest/features/mount policy; set CPU/RAM; refresh sanitized mount copies; reject if already running; spawn detached backend process; write PID; poll for IP; remember IP/rebuild managed SSH config when enabled; probe key and optionally start legacy Docker forward. | Wait level is IP, not end-to-end SSH/agent readiness. IP timeout returns exit 1 but leaves the spawned VM/PID for inspection. An already-running VM is an error. Preserve this legacy behavior and help meaning. |
| `ssh NAME` | Require running VM with IP, then launch interactive OpenSSH using vmcrate key/known-host options. | Returns the SSH process exit status; it does not install keys or wait for agent readiness. |
| `exec NAME ARGV...` | Require running VM/IP, invoke `ssh` in BatchMode, append all arguments after `user@ip`. | OpenSSH accepts a remote command as a string; its client joins remote command arguments with spaces. The local argument vector therefore does **not** preserve remote argv boundaries. The current code comment's `"$@"` analogy is not guaranteed by this implementation. Treat as a known argv/quoting bug; do not use it as the agent protocol or claim arbitrary argv safety. Fix belongs to a separately scoped implementation task. |
| `stop NAME` | Call legacy Docker-forward cleanup, issue backend stop quietly, remove PID, audit/report success. | Backend stop is best-effort here; command does not establish confirmed stopped state before removing PID. Retain current command meaning until lifecycle work is separately accepted. |
| `rm NAME` | Stop forwards; best-effort stop/delete; verify backend VM is gone; only then remove config, mounts, PID, host key, sanitized copies and refresh SSH config. | If backend deletion did not remove the VM, return an error and retain metadata/host key. This is safer than claiming removal, but other cleanup details are best-effort. |
| `compose up/exec/stop/down` | Compose orchestrates the same single-VM create/start/SSH primitives with project names, per-service backend selection, dependencies, optional provisioning and secret operations. `compose exec` delegates to the same remote exec path. | Do not change existing compose lifecycle or silently reinterpret compose services as agent sandboxes. The exec argv issue also applies to compose exec. |

`provision` has content-based step markers and skips completed same-content steps unless forced; this supports bootstrap reuse but does not itself establish SSH key auth or agent readiness. Existing `secret push` and OAuth push explicitly deliver credentials into the guest; OAuth refresh tokens stay host-side. `docker enable` forwards access to the host daemon and grants guest processes host-root-equivalent authority. This is not a private guest Docker Engine and must remain a distinct opt-in mode.

## Proposed sandbox state machine (design only)

Use a separate sandbox/session record and explicit transitions; do not overload legacy VM `.conf` fields to imply readiness. Candidate phases:

```text
Absent -> Allocating -> Booting -> Bootstrapping -> Ready -> AgentRunning
                                  |                  |             |
                                  +-> Failed         +-> Failed    +-> Exited
Ready/AgentRunning/Exited -> Stopping -> Stopped -> Removed
```

The durable record should distinguish phase from reachability/health (`unknown`, `reachable`, `unreachable`, `error`) and store owner, selected capability profile, source workspace identity, private workspace path/identity, agent session id/process status, and resources requiring cleanup. Exact schema, locking, crash recovery, and migration are unaccepted design decisions. Current file writes are atomic individually, but there is no proven cross-process serialization or reconcile behavior; lifecycle correctness is a Phase 1 prerequisite.

Recommended orchestration rules for review:

1. Resolve and validate host × backend × guest × capability × workload profile before creating a VM, writing sandbox state, exposing a port, or transferring credentials.
2. On initial `run`, create an isolated guest and a private workspace copy. Do not mount the user's checkout writable into the guest. Dirty, ignored, untracked, or unsupported source trees must not be silently omitted; clone/snapshot policy is a separate ADR. Until that ADR exists, reject ambiguous inputs safely.
3. `run` readiness requires backend running, guest SSH reachable and authenticated, required bootstrap complete, selected toolchain executable, and agent process/session supervisor ready. An IP is an intermediate signal only.
4. Run guest commands through a designed argv transport. Do not compose untrusted argv into a shell string. Interactive shell is a separate explicit mode.
5. Treat cleanup as a recorded transition with bounded waits and retained diagnostic state on failure. Do not delete unknown backend resources during reconciliation.
6. Alpha is for trusted workloads and does not claim resistance to guest root or egress control. Safe beta remains blocked until host-enforced network policy and credential boundaries are demonstrated on the admitted backend/host path.

The Phase 0 recommendation in this historical baseline was to move `start`'s already-running check before resource updates and sanitized-copy refresh and to make `stop` confirmation-aware and bounded. Those P1 changes are now implemented with the limits documented in the linked lifecycle contract; `rm` post-stop delete/existence calls and `start`'s checked preflight remain unbounded. No live hypervisor check was performed.

For the proposed sandbox `run`, recommend create-only behavior by default and an explicit `--reuse` for idempotent reuse when accepted identity/configuration matches the requested agent and workspace. Reuse the same active session rather than launching a duplicate. A mismatch must fail with a conflict. Exact fingerprint fields and behavior for stopped/terminal sessions need architect approval; this does not change plain `start`'s existing already-running error.

## Architecture boundaries

```mermaid
flowchart LR
  CLI[CLI orchestration] --> Preflight[Host × backend × guest × capability]
  Preflight --> State[Sandbox/session state]
  Preflight --> Adapter[Selected VM backend]
  Adapter --> Guest[Linux guest]
  CLI --> Copy[Private workspace copy]
  Copy --> Guest
  Guest --> Supervisor[Session supervisor]
  Supervisor --> Agent[Selected agent]
  Guest --> Egress[Host-enforced egress: unproven]
  Egress --> Broker[Credential broker: proposal]
  CLI --> Port[Explicit host-to-guest TCP forward]
```

The egress/broker components are targets, not existing vmcrate features. Network feasibility work is independent and must report its own evidence. No guest firewall or guest-owned route/DNS policy is host enforcement.

## Compatibility constraints

- Keep existing `create`, `start`, `ssh`, `exec`, `stop`, `rm`, `docker`, and `compose` spellings and meanings. In particular, do not change legacy `start` from IP-wait behavior or make it imply agent readiness.
- New sandbox metadata must be additive and old VM metadata must continue to route by its recorded `BACKEND`, with existing fallback behavior for older metadata.
- Capability rejection must identify the host/backend/guest/capability combination and occur before side effects.
- Existing direct guest secret/OAuth delivery and privileged host Docker socket forwarding remain separately named trust modes. A future broker/private engine cannot silently replace them.
- The Phase 0 source snapshot had an SSH `exec` remote-argv boundary defect. P1 added POSIX quoting and isolated managed SSH settings; local parser/effective-config checks pass, but no live SSH server or guest argv echo was used. See the managed SSH transport contract.

## Phase 0 disposition

This document records source-grounded baseline and design constraints only. It does not close the Tart host-side egress feasibility gate, prove safe-beta enforcement, choose workspace snapshot semantics, or validate live VM behavior. Those require the independent network/security work and architect decisions.
