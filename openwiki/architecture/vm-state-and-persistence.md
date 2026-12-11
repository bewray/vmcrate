---
type: architecture concept
title: VM State, Files, and Lifecycle Invariants
description: Describes the per-VM metadata, mounts, process diagnostics, synchronization copies, provisioning markers, secrets, and OAuth stores rooted at STATE_DIR. Explains how commands reconcile persistent local state with backend-reported VM state and how failures preserve or remove those records.
tags: [VM lifecycle, persistence, STATE_DIR, mounts, secrets, OAuth]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-6062b92f0a3086b39d2b0ad3
    resource: repo://src/commands/create.rs
  - id: openwiki-source-43469bbe0ad12818560bf051
    resource: repo://src/commands/info.rs
  - id: openwiki-source-752df57f188676b2b18fc14f
    resource: repo://src/commands/lifecycle.rs
  - id: openwiki-source-385fb59ae7c73043a3786b07
    resource: repo://src/commands/restart.rs
  - id: openwiki-source-929f74b2e3d602bbb3e78e6a
    resource: repo://src/commands/start.rs
  - id: openwiki-source-597ac34c06343b23b8eadf82
    resource: repo://src/commands/sync.rs
  - id: openwiki-source-2a737474d86fc75cc9d9694f
    resource: repo://src/config.rs
  - id: openwiki-source-0db902c87418400da78653df
    resource: repo://src/logging.rs
  - id: openwiki-source-a6558efee6d75213147423ac
    resource: repo://src/oauth.rs
  - id: openwiki-source-c4b324c28d245fea0721db10
    resource: repo://src/provision.rs
  - id: openwiki-source-c4c6b74211def38730e50de9
    resource: repo://src/secrets.rs
  - id: openwiki-source-03e83d53810c2b47aee3578a
    resource: repo://src/state.rs
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# VM State, Files, and Lifecycle Invariants

`STATE_DIR` is the host-side control plane for vmcrate. Its default is `~/.vmcrate` (configurable through `STATE_DIR`); it is not the VM disk and is not a backend database. The backend (Tart) remains authoritative for whether a VM exists, is running, and has an IP, while local files retain the inputs and operational history needed to start, inspect, and reconcile that VM.

## State layout

For a VM named `<name>`, the important paths are:

| Path | Ownership and contents | Operational meaning |
| --- | --- | --- |
| `$STATE_DIR/<name>.conf` | Atomic `KEY=value` metadata, mode `0600` | VM identity and desired settings: `BASE_IMAGE`, `OS`, `SSH_USER`, `SSH_PASSWORD`, `CPU`, `MEMORY_MB`, `DISK_GB`, `CREATED`; `IP` may be refreshed after start. The password makes this file sensitive. |
| `$STATE_DIR/<name>.mounts` | Atomic, mode `0600`, one `host<TAB>alias<TAB>flags` record per mount | Declared mounts. Flags include `ro`, `force`, and `sanitize`; adding the same host replaces its record. |
| `$STATE_DIR/<name>.pid` | Atomic, mode `0600`, one PID | The detached `tart run` process started by vmcrate; it is diagnostic process state, not proof that the backend VM is running. |
| `$STATE_DIR/logs/<name>.log` | Detached backend stdout/stderr | Start-time run output, useful when IP discovery fails. |
| `$STATE_DIR/logs/vmcrate.YYYY-MM-DD.log` | Redacted, daily rotating tracing log | Application diagnostics; old daily files are pruned after 14 days. |
| `$STATE_DIR/logs/audit.log` | Mode `0600`, one-line redacted audit events | Lifecycle decisions such as `vm_started`, `vm_stopped`, and `vm_removed`. |
| `$STATE_DIR/sync/<name>/<alias>/` | Fresh host copies for `sanitize` mounts | Data presented to the guest instead of the original host path. |
| `$STATE_DIR/tmp/` | Materialized step-script scratch space | Temporary provisioning support data. |
| `$STATE_DIR/provisioned/<name>/` | `<NN>-<slug>.done` markers containing a script SHA-256 and timestamp | Successful provisioning steps; a matching hash makes a step idempotent. |
| `$STATE_DIR/logs/<name>.provision.log` | Provisioning output, mode `0600` | Output can contain sensitive material and is kept separate from the run log. |
| `$STATE_DIR/secrets/<name>/<KEY>` | Host secret files, mode `0600` | Secret values delivered through the secret channel; this tree is intentionally not mountable. |
| `$STATE_DIR/oauth/<name>/<provider>.json` | Host-only OAuth token sets, mode `0600` | Authorization and refresh-token custody; refresh tokens never enter the guest. |
| `$STATE_DIR/id_ed25519_sandbox[.pub]` | Shared sandbox SSH identity | Used for host-to-guest access rather than per-VM metadata. |

The state implementation creates the state and `logs` directories with `mkdir -p`. Missing `.conf` is the canonical “VM not found” condition for metadata operations; missing optional files such as mounts, PID, secrets, or markers are treated as empty by their readers.

## Three different views of lifecycle state

Do not collapse these views into one “status” flag:

```mermaid
stateDiagram-v2
    [*] --> MetadataAbsent
    MetadataAbsent --> MetadataPresent: create writes conf and mounts
    MetadataPresent --> Starting: start validates metadata and mounts
    Starting --> BackendRunning: backend reports running and IP found
    Starting --> MetadataPresent: no IP before timeout
    BackendRunning --> MetadataPresent: stop removes pid
    BackendRunning --> BackendRunning: info reads backend state and IP
    MetadataPresent --> MetadataAbsent: rm deletes local metadata after backend delete
    BackendRunning --> MetadataAbsent: rm stops then deletes backend and metadata
    BackendRunning --> MetadataPresent: process/backend stop leaves stale or removed pid
```

This diagram separates persistent metadata from the backend's runtime state; the PID and log are evidence about the detached process, not an independent lifecycle authority.

*The lifecycle diagram shows persistent metadata transitions separately from backend-reported runtime state and process diagnostics.*

### Backend-reported state

`info` requires local metadata, then queries `api::vm_state`; it displays the backend state and only requests an IP when the state is `running`. `start` also checks `api::vm_running` immediately before spawning, waits for `api::vm_ip`, and stores the discovered IP in `.conf` only when SSH config synchronization is enabled. Consequently, an `IP` key is a cached convenience, not a liveness guarantee.

### PID and logs

A successful detached launch returns a PID, which `start` writes to `<name>.pid`. `stop` and `rm` remove that file, but a missing or stale PID must not be interpreted as backend absence: commands use backend APIs for existence/running checks. Run output remains in `<name>.log` so a timeout or failed guest boot can be investigated. Logging is best-effort at initialization, writes redacted tracing and audit output, and keeps audit lines single-line and mode `0600`.

### Persistent metadata

Creation validates the guest, backend capability, image, and all mounts before cloning. It clones first, then writes `.conf` and an empty `.mounts`; disk-size adjustment is warning-only because Tart can grow but not necessarily shrink a disk. A partially completed create can therefore leave a backend clone without complete local metadata, which is why normal commands require metadata while compose's named teardown variants can operate on known full names.

Names are normalized at command boundaries. A configured `VM_NAME_PREFIX` is added to short names on create and accepted again by later commands; the missing-VM hint points users to the short form. `.conf` is written atomically and its values are constrained to single-line safe values.

## Start, stop, restart, and remove invariants

The effective start sequence is:

1. Require the backend and local `.conf`.
2. Read OS, Rosetta, CPU, and memory with defaults and persist CPU/RAM through the backend's `set` operation.
3. Re-check every declared mount against the security policy; fail closed.
4. Refresh every `sanitize` mount into `$STATE_DIR/sync/<name>/<alias>`; an `rsync` failure aborts start rather than exposing stale or unsafe data.
5. Build run arguments using the sanitized root where applicable, reject an already-running backend VM, and launch detached with `<name>.log`.
6. Write the PID, poll for a backend IP, and return status 1 with the log path if no IP appears before the configured timeout.

`stop` requires the backend and either local metadata or backend existence, calls the backend stop operation, removes the PID, and audits the stop. `restart` detects the current run mode from backend state and process listings: plain restart always stops and starts, while an explicit `--gui` or `--headless` already matching the current mode is a no-op.

`rm` stops and asks for explicit `y` unless forced, deletes the backend VM, then removes `.conf`, `.mounts`, PID, and that VM's sanitized-copy directory. It verifies backend absence before reporting success. If Tart did not remove the VM, metadata has nevertheless been cleaned and the command fails with a reconciliation warning; operators should check `tart list`. Removing a clone source warns about local metadata whose exact `BASE_IMAGE` references it, but existing Tart copy-on-write clones remain usable.

## Mount synchronization and security boundaries

Mount records are durable declarations, not proof that a path is currently safe. `create` validates them before cloning and `start` validates them again, so policy changes or moved paths fail closed at the next start. A sanitized mount is copied into `sync` before launch and can be refreshed independently with `vmcrate sync`; only mounts carrying `sanitize` participate. `rm` removes the VM's sync subtree, preventing stale copies from accumulating under the old VM name.

The secrets and OAuth roots are deliberately outside allowed mount roots and denied as mount targets. Secret values are stored atomically with `0600`, registered for redaction, and delivered without putting values in argv. OAuth authorization runs on the host using Authorization Code + PKCE and a loopback redirect; only short-lived access tokens are delivered to the guest as `OAUTH_<PROVIDER>_TOKEN`. Refresh tokens and client secrets stay in the host OAuth JSON store.

See [Mounts and Secret Boundaries](../security/mounts-and-secret-boundaries.md) for the policy boundary and [Configuration and Diagnostics](../operations/configuration-and-diagnostics.md) for operational logging and configuration guidance.

## Provisioning markers and safe retries

Provisioning executes ordered scripts over SSH with the script on stdin. For each script, the slug identifies the step independent of its current list position and the marker stores its SHA-256. A matching marker skips the step; `--force` reruns it. A successful run writes or replaces the marker, while a failed step stops the run and leaves no completion marker, so retrying does not falsely report success. The provision log is separate and mode `0600`; step environment includes the VM name, IP, and guest secrets directory, not secret values embedded in a shell preamble.

The practical reconciliation rule is: treat backend queries as authoritative for backend existence and runtime, treat `.conf` and `.mounts` as the desired local contract, treat PID/log files as diagnostics, and only claim a completed provisioning step when its content hash marker exists. When these disagree, inspect `tart list`, the per-VM run log, audit log, and metadata rather than repairing state by assuming that one file is authoritative.
