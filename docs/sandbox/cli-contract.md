# Agent sandbox CLI contract proposal

**Status:** proposed for architecture review; commands below are not implemented and are not public compatibility commitments.

**Date:** 2026-12-11.

## Goals and compatibility

Add an agent workflow as an orchestration layer. Keep current `create/start/ssh/exec/stop/rm` and `compose` behavior intact. In particular, `start` continues to start a VM and wait for an IP; it must not become an agent-ready command. Existing Compose remains a multi-VM project interface, not a sandbox alias.

The proposed `run` owns an agent sandbox lifecycle. Names are explicit and unique. It preflights the host/backend/guest/capability/workload tuple before any side effect, then creates/starts a Linux guest, prepares a private workspace, waits for SSH key authentication and toolchain/agent readiness, and starts a session. It does not rely on the current `exec` argv behavior: that path currently sends arguments through OpenSSH, which joins remote command components into a string instead of preserving the local vector boundaries.

## Recommended initial command shapes

```text
vmcrate run --agent <opencode> --workspace <PATH> --name <NAME> [--detach] [--reuse]
vmcrate attach <NAME>
vmcrate workspace diff <NAME> [--check]
vmcrate workspace apply <NAME> [--yes]
vmcrate port publish <NAME> <GUEST_PORT> [--host 127.0.0.1] [--port <HOST_PORT>]
vmcrate port unpublish <NAME> <GUEST_PORT>
```

`--name` is required (no generated name in the first contract); `--agent` is required and initially admits only `opencode`. `--workspace` is required and resolves relative to the caller's current directory. Host/backend/guest/workload/profile flags should be added only after their accepted support matrix exists. Avoid a generic `--backend` override on `run` unless capability preflight and support admission define each combination.

Suggested help summary:

```text
run       Create a private agent workspace, prepare its VM, and start an agent session
attach    Attach to a running or detached agent session
workspace Inspect or explicitly apply changes from the private workspace
port      Publish a guest TCP service on a host loopback address
```

This is not real `--help` output; clap implementation and localized help remain future work.

## Semantics and idempotence

| Command | Success behavior | Repeat behavior |
|---|---|---|
| `run ... --name N` | Foreground by default: stream the session and return the agent's exit status. On complete readiness print the exact attach hint. `--detach`: establish a durable session, wait until attach is valid, print `vmcrate attach N`, then return 0. | Default is create-only: if N exists, fail with a conflict. With explicit `--reuse`, reuse only when accepted sandbox identity/configuration matches; never start a duplicate active session. A mismatch fails with a conflict; never overwrite. Exact identity fields and stopped/terminal-session behavior need architect approval. |
| `attach N` | Attach to the current session and relay terminal signals/resize where supported; return the session's final exit status when it exits. A disconnected still-running session is reattached, not duplicated. | Repeated attach reconnects to the same session. If session is terminal, report its recorded exit status and do not relaunch the agent. |
| `workspace diff N` | Compare private task workspace to its captured base; list paths and show a reviewable unified diff. Never write to the original host checkout. `--check` validates conflict/base status without rendering patch content. | Read-only and repeatable for unchanged workspace state. |
| `workspace apply N` | Show source checkout, target paths, change counts and conflicts before writing. Default requires interactive confirmation; `--yes` is explicit consent. Apply only non-conflicting paths whose host base still matches the captured base; any detected conflict fails preflight before writes. | After successful apply, repeated apply reports no changes. It must not apply a stale patch twice or overwrite concurrent host edits. A mid-apply I/O failure needs staged writes plus backup/rollback where possible and a recoverable error report; do not claim multi-file atomicity without a transaction. |
| `port publish N GUEST_PORT` | Create host-to-guest TCP forwarding. Default host bind is exactly `127.0.0.1`; host port defaults to guest port, with collision reported. Print effective host address only after listener and guest target are ready. | Same mapping is a no-op only when its persisted parameters match and its listener is healthy; differing mapping conflicts. Never broaden bind address on retry. |
| `port unpublish N GUEST_PORT` | Remove only the named managed mapping and report cleanup result. | Removing an absent mapping succeeds with a clear “already absent” result. Unknown/stale resource cleanup errors remain visible. |

Workspace snapshot/clone semantics remain undecided: git worktree/clone versus a snapshot that includes selected local/untracked content. The CLI cannot promise faithfully captured workspaces until the source inclusion rules and path/symlink protections are approved. Until then, the implementation must reject cases it cannot represent without data loss.

## Errors and exit codes

Use the repository's existing top-level convention: successful command result passes through; `anyhow` errors print one `ERROR:` diagnostic and exit 1. Proposed command-specific rules:

- Invalid syntax, unsupported capability, invalid workspace, name conflict, or failed preflight: exit 1; diagnostic names the failed stage and supported tuple when known. Capability failure precedes state/VM/port/credential side effects.
- `run` setup/readiness failure: exit 1 and identify phase (`preflight`, `create`, `boot`, `SSH auth`, `bootstrap`, `toolchain`, `agent start`). Retain enough phase/resource state for inspect/recovery. Rollback policy for a newly allocated but failed sandbox is an architect decision; do not hide a failed cleanup.
- Foreground `run` and `attach`: return the agent's exit code; if terminated by signal N, return `128 + N` when representable. Setup errors remain 1. Detached `run` returns 0 only after attachable session readiness, not merely VM IP or SSH port open.
- `workspace diff` returns 0 when the diff is produced; `--check` returns 1 when conflicts or a changed base are detected, and 0 when safe to apply. `apply` returns 1 on any conflict, denied path, or failed write; no partial writes on detected preflight conflicts.
- `port publish` returns 1 for unsupported transport, invalid port, collision, bind/listener failure, or stale-state ambiguity. It must never fall back to `0.0.0.0`.
- Ctrl-C/Ctrl-TERM handling and whether cancellation leaves a recoverable VM/session or triggers cleanup must be explicitly implemented and tested; proposed conventional signal result is 130/143 after bounded cleanup.

The exact representation of agent exit codes above 128 and signals is a portability decision; the table is a recommended Unix CLI contract, not an observed behavior of a new command.

## Proposed error/help examples

Illustrative diagnostics (wording may change; behavior is the contract):

```text
ERROR: sandbox 'project' already exists in phase Ready; choose another --name
ERROR: unsupported capability 'port-forward' for host=linux/arm64 backend=vetu guest=linux/arm64
ERROR: run stopped during SSH authentication; VM retained for inspection
ERROR: workspace apply conflict: src/main.rs changed in the host checkout since run began; no paths written
ERROR: host port 3000 is already reserved; no listener was created
```

`--help` for `run` should explain private workspace copy, supported agent values, readiness meaning, foreground vs `--detach`, name conflict semantics, and alpha trust boundary. `workspace apply --help` must say it modifies the original host checkout only after explicit confirmation and conflict checking. `port publish --help` must say it is host-to-guest TCP, defaults to IPv4 loopback, and does not control guest-to-host access.

## Direction and trust boundaries

- `port publish` is host → guest dev-service exposure. It is separate from guest → host access and from existing `docker enable`, which grants guest processes host-daemon authority.
- Workspace copy/apply is distinct from native mounts. The original checkout remains untouched until explicit apply; the guest never gets write access to it through this workflow.
- Alpha permits a trusted agent workload only. The command must not claim host-enforced egress, credential-broker protection, or resistance to guest root. Safe beta stays gated on independent host-side enforcement evidence.
- A workload profile (OpenCode/toolchain) is not a guest OS or VM backend. Check the full capability tuple before side effects.

## Decisions needed from architect

1. Accept or revise create-only `run --name NAME --agent opencode --workspace PATH`, with explicit `--reuse` for matching identity and conflicts otherwise.
2. Choose workspace capture model and define included ignored/untracked files before implementation.
3. Accept foreground default, `--detach`, and exact cancellation/partial-create cleanup policy.
4. Accept the all-or-nothing conflict preflight for workspace apply and its default interactive confirmation.
5. Accept loopback-only initial port publish and the required managed unpublish operation.
6. Decide whether/when a supported backend/host matrix can admit these capabilities. The current source baseline does not establish agent workflow or port-forward support.

No source CLI implementation, generated documentation, or tests were changed for this proposal.
