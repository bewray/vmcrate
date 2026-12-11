---
type: workflow
title: Single-VM Lifecycle and Remote Access
description: End-to-end lifecycle of a VM crate VM, from validated image cloning and mount configuration through startup, IP and SSH readiness, remote operations, restart, stop, and removal. Highlights ordering, failure boundaries, retries, and best-effort cleanup.
tags: [vm-lifecycle, remote-access, ssh, mounts, operations]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-a8bf68db7124bfa9dc17f846
    resource: repo://src/api.rs
  - id: openwiki-source-0b13cd92af2831f8cec40533
    resource: repo://src/commands/cp.rs
  - id: openwiki-source-6062b92f0a3086b39d2b0ad3
    resource: repo://src/commands/create.rs
  - id: openwiki-source-752df57f188676b2b18fc14f
    resource: repo://src/commands/lifecycle.rs
  - id: openwiki-source-ea1d1bc33954eeaaec07e098
    resource: repo://src/commands/remote.rs
  - id: openwiki-source-385fb59ae7c73043a3786b07
    resource: repo://src/commands/restart.rs
  - id: openwiki-source-929f74b2e3d602bbb3e78e6a
    resource: repo://src/commands/start.rs
  - id: openwiki-source-c6ae355b5354c6e7e9c4bdbe
    resource: repo://src/ctx.rs
  - id: openwiki-source-35a37808e7036baecc52bf27
    resource: repo://src/ssh.rs
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# Single-VM Lifecycle and Remote Access

This page follows one VM through the CLI lifecycle. Commands address the user-facing name; `Ctx::normalize_name` adds the configured prefix and validates it before the name reaches the state directory or guest-facing commands. The backend API is deliberately narrow: commands call `api`, while backend-specific operations remain behind the selected backend implementation. See [VM state and persistence](../architecture/vm-state-and-persistence.md) for the on-disk state model and [hypervisor backends](../integrations/hypervisor-backends.md) for backend capabilities.

## End-to-end sequence

```mermaid
sequenceDiagram
    participant User
    participant CLI
    participant State
    participant API
    participant Backend
    participant Guest
    User->>CLI: create name image options mounts
    CLI->>CLI: validate name guest policy values and mounts
    CLI->>API: require backend
    API->>Backend: check capability and availability
    CLI->>API: pull image when needed
    API->>Backend: pull cached image
    CLI->>API: clone image as VM
    API->>Backend: create independent VM
    CLI->>State: write conf and mounts
    User->>CLI: start name
    CLI->>State: read resources and mounts
    CLI->>API: set resources and build run args
    CLI->>API: run detached
    API->>Backend: launch VM and log
    CLI->>API: poll for IP
    API->>Backend: query IP
    CLI->>Guest: probe SSH key
    User->>CLI: keyinstall exec or cp
    CLI->>Guest: wait for TCP SSH and connect
    User->>CLI: restart stop or rm
    CLI->>API: stop or delete best effort
    API->>Backend: change VM state
    CLI->>State: remove or refresh metadata
```

This diagram shows the normal control flow; the detailed failure boundaries below are important because several cleanup operations intentionally do not turn into hard failures.

## Create: validate first, then clone

`create` resolves defaults for OS, SSH credentials, CPU, memory, disk, and image. It validates the SSH user and single-line configuration values, validates the disk as an integer number of GB, checks the guest OS against the selected backend, requires the backend binary, parses mount specifications, rejects alias collisions, and applies the mount security policy. These checks occur before cloning, so invalid configuration, unsupported guests, unsafe paths, and malformed mounts do not leave a newly cloned VM behind. An explicit image is accepted even when its best-effort family hint does not match the selected OS; the mismatch is a warning rather than a rejection.

If an image string contains `:`, `create` treats it as an OCI-style reference and pulls it when it is not already present. It then checks whether the target VM exists and clones the image. The clone is independent: removing the clone does not remove its local OCI cache entry or local source VM. Disk sizing is attempted after cloning, but a backend disk-size failure is only a warning because the backend may support growth but not shrinking.

After cloning, `create` writes the VM configuration and an initially empty mounts file, then adds each validated mount to state. This is the principal post-clone failure boundary: failures while writing metadata or adding mounts are returned, but this path does not call a compensating delete, so operators should inspect the backend and use removal if a later create step fails. The configured mount policy is rechecked at start, so changing policy between create and start fails closed rather than silently starting with an unsafe mount. Mount and secret policy details are covered in [mounts and secret boundaries](../security/mounts-and-secret-boundaries.md).

### Create ordering and pre-state checks

The practical ordering is:

1. Normalize and validate the final VM name.
2. Resolve defaults and validate SSH, disk, guest OS, image value, and backend capability.
3. Parse mounts, check aliases, and validate every host path against policy.
4. Pull a missing OCI image.
5. Reject an existing target, then clone.
6. Attempt disk sizing, write configuration, and add mounts.

The backend capability gate and mount checks are deliberately before clone. Pulling is also before clone, but a failed pull does not create VM state. A failed clone likewise leaves no successfully created clone from this command, subject to the backend's own behavior.

## Start and IP readiness

`start` requires the backend and an existing state record, reads OS, Rosetta, CPU, and memory settings, and persists CPU/RAM through the backend before launching. It rechecks every mount against the current security policy; sanitized mounts are synchronized into the VM-specific sync root, and an rsync failure aborts start before launch. Backend capability checks in run-argument construction reject unsupported GUI mode, host mounts, or Rosetta before the detached process is spawned.

The VM is launched detached with a log file and its PID recorded in state. Start then polls the backend for an IP every two seconds until `ip_wait_seconds`. If no IP appears, it warns with the VM log path and returns status `1`; it does **not** automatically stop the detached VM or remove its PID/state, so recovery is operational (`logs`, `stop`, or `restart`) rather than an implicit cleanup.

When an IP is found, optional managed SSH configuration is refreshed and the IP is stored in the VM configuration. SSH configuration refresh is best effort: a failure is a warning and does not make an otherwise running VM fail. Finally, `start` probes `ssh ... true` in batch mode. A failed probe is informational—the VM remains running and the user is told to run `keyinstall`; IP readiness is not equivalent to key authorization or full SSH daemon readiness.

## SSH, key installation, exec, and copy

All SSH and SCP operations use the configured key with `IdentitiesOnly=yes`, disable host-key persistence, and suppress noisy SSH logging. `ssh` and `exec` first require a running VM with an IP. `ssh` is interactive and passes through the remote exit code. `exec` enables `BatchMode=yes`, passes command arguments separately (an empty command becomes an empty argument), and also passes through the remote exit code; it therefore requires the key already to work.

`keyinstall` also requires a running VM and a local public-key file. It reads the public key, constructs a remote command that creates `~/.ssh`, appends the key to `authorized_keys`, and applies modes 700 and 600. It uses `expect`, not `sshpass`. Before spawning `expect`, SSH waits for TCP port 22, retrying with one-second connection attempts and 500 ms sleeps until the configurable `VMCRATE_SSH_READY_TIMEOUT_SECONDS` (180 seconds by default). The password is supplied through `VMCRATE_EXPECT_PASS` rather than embedded in the Tcl script; the remote command is Tcl-escaped. A missing public key, invalid address, SSH readiness timeout, failed `expect`, or nonzero SSH result is a hard key-install failure.

`cp` accepts exactly one VM-qualified side: `<vm>:<guest path>` to pull or the reverse to push. It rejects two VM sides and two plain host paths, requires the VM to be running, and invokes `scp` with the guest path as a separate argument rather than a shell command. A nonzero `scp` result is an error. These commands do not start a stopped VM or install a key automatically.

## Stop, restart, and removal

`stop` requires the backend before checking whether the VM is known, then calls the quiet backend stop, removes the PID record, audits the stop, and reports success. Backend stop errors are intentionally ignored: stopping is best effort, so a successful command does not prove the hypervisor process is gone. `restart` detects the current run mode from backend state and host process arguments. A plain restart stops a running VM and starts it again; a stopped VM is simply started. `--gui` and `--headless` are mutually exclusive. An explicit request for the mode the VM already uses is a no-op; changing mode performs a stop/start cycle.

`rm` requires explicit confirmation unless `--force` is supplied. It warns about known image dependents, then best-effort stops and deletes the backend VM. It verifies deletion afterward. Regardless of backend delete's reported result, it attempts to remove the VM configuration, mounts file, PID record, sanitized sync directory, and managed SSH configuration entry. Those local cleanup operations are individually best effort; SSH configuration rebuild failures are warnings. If the backend still reports the VM, removal returns an error while metadata has already been cleaned, so `tart list` (or the selected backend's equivalent) is the source of truth for manual recovery.

The clone's source is not owned by `rm`: clone disks are independent, and the base image or source VM remains available. A failed or interrupted lifecycle should therefore be treated by layer: backend state may need explicit stop/delete, while local metadata and sanitized copies can be cleaned by retrying removal or inspecting the state directory.

## Operational invariants

- No user-provided VM name, SSH user, mount path, or configuration value is accepted without validation at its relevant boundary.
- Unsupported backend/guest combinations and unsafe mounts fail before VM clone or VM launch.
- Running-dependent operations (`ssh`, `exec`, `cp`, and `keyinstall`) require both a running state and an IP; only key installation waits for TCP SSH readiness.
- Start timeout, stop, delete, disk sizing, and SSH-config refresh have intentionally different failure semantics: timeout leaves the VM for recovery, stop/delete are best effort, disk sizing and SSH-config refresh warn, and delete is verified before reporting success.
- The backend API is the integration boundary for pull, clone, resource changes, run, IP, stop, and delete; command code should not bypass it when adding lifecycle behavior.
