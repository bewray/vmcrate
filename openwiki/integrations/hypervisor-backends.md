---
type: system integration concept
title: Hypervisor Backends and Platform Capabilities
description: Documents the backend-neutral hypervisor seam, Tart and vetu behavior, platform and guest capability gates, and lifecycle probes used to start and inspect VMs safely.
tags: [backends, hypervisor, tart, vetu, capabilities, platform]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-a8bf68db7124bfa9dc17f846
    resource: repo://src/api.rs
  - id: openwiki-source-e135e44b3250fb12344456ab
    resource: repo://src/backends/mod.rs
  - id: openwiki-source-67073a148da77c30d6a1f6c0
    resource: repo://src/backends/tart.rs
  - id: openwiki-source-4f6b2409a967222ca4050dbc
    resource: repo://src/backends/vetu.rs
  - id: openwiki-source-6062b92f0a3086b39d2b0ad3
    resource: repo://src/commands/create.rs
  - id: openwiki-source-540e89778c123a43201880d9
    resource: repo://src/commands/init.rs
  - id: openwiki-source-929f74b2e3d602bbb3e78e6a
    resource: repo://src/commands/start.rs
  - id: openwiki-source-e75a464dfb0e4005755d8562
    resource: repo://src/platform.rs
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# Hypervisor Backends and Platform Capabilities

vmcrate keeps hypervisor-specific behavior behind a small backend seam. Commands use `crate::api`; they do not construct Tart or vetu commands directly. The configuration selects one backend for the process, while the platform layer owns guest-OS vocabulary and host-specific probes. This separation lets lifecycle commands remain backend-neutral and makes unsupported combinations fail before a VM is created. See [system boundaries](../architecture/system-boundaries.md) for the surrounding layering and [VM lifecycle](../workflows/vm-lifecycle.md) for the command-level workflow.

## Selection and capability gates

`BACKEND` is parsed from configuration or `VMCRATE_BACKEND` using the canonical values `tart`, `vetu`, `avf`, and `qemu`; `apple` is an alias for `avf`. The default is `tart`. `tart` selects the Tart implementation and `vetu` selects the implemented vetu adapter. `avf` and `qemu` are recognized configuration values, but remain reserved: the central selector returns an error instead of silently choosing another hypervisor.

```mermaid
flowchart TD
    Config["Config BACKEND"] --> Parse["BackendKind parse"]
    Parse --> Select["api backend selector"]
    Select --> Tart["Tart backend"]
    Select --> Vetu["vetu backend"]
    Select --> Reserved["avf or qemu: fail closed"]
    Tart --> GuestT["macOS or Linux guest"]
    Vetu --> GuestV["Linux guest only"]
    GuestT --> RunT["Tart run capabilities"]
    GuestV --> RunV["headless vetu run"]
    RunT --> Start["detached start"]
    RunV --> Start
```

*The selection path distinguishes implemented Tart and vetu adapters from recognized-but-reserved backends and then applies guest and run-mode capabilities.*

The API applies capability policy before delegating run-argument assembly:

- Tart supports macOS and Linux guests. Its run arguments can select `--no-graphics`, enable Linux-only Rosetta with `--rosetta rosetta`, and pass host directories as `--dir=ALIAS:HOST_PATH[:ro]`.
- vetu supports Linux guests only. It is headless, has no host-directory mount support in vmcrate, and does not support Rosetta. `api::build_run_args` rejects a GUI request, any mount, or `ROSETTA=yes`; the vetu adapter then emits no run flags, because resources are persistent VM settings and `vetu run` takes the VM name only.
- Guest capability is checked during `create`, after parsing the guest OS but before pulling, cloning, or writing VM state. `windows` is recognized as a guest value for platform modeling but `validate_guest_os` rejects it, and the backend gate rejects any guest not supported by the selected implementation.

A vetu configuration is therefore a real supported path, not merely a future enum value: its binary, lifecycle operations, status probes, and detached runner are implemented. The reserved `avf` and `qemu` values intentionally fail at the selector and remain unavailable to all API operations. See [configuration and diagnostics](../operations/configuration-and-diagnostics.md) for configuration precedence and troubleshooting.

## The backend-neutral API seam

`Backend` is a stateless trait. Configuration is passed to every operation rather than stored in a backend instance. Its responsibilities cover the full VM boundary:

- admission and diagnostics: `require`, `version`, `list`, `exists`, and `state`;
- lifecycle and sizing: `pull`, `clone`, `set_resources`, `set_disk_size`, `stop`, and `delete`;
- runtime: `run_detached`, `run_mode_from_ps`, `build_run_args`, and `describe_run`;
- readiness: `running`, `ip`, and `require_running`.

The public API re-exports only the small interop types (`BackendKind` and `RunMode`) and forwards these operations through the selector. Thus a command can ask for `api::vm_state`, `api::require_running`, or `api::run_detached` without importing a backend module. Best-effort stop/delete operations swallow selector or backend errors; result-returning operations preserve failures. An unavailable backend produces `"unavailable"` for the version display and no mode for run-mode detection.

`init` is the first operational admission point: it calls `api::require_backend`, prints the selected backend and its version, then creates the SSH key if needed. Tart reports `tart --version`; vetu reports `vetu --version`; unreadable version output falls back to `ok`. A missing binary fails with an install-oriented error, before initialization continues.

## Tart adapter: command and state semantics

The Tart adapter wraps the CLI with argument arrays rather than shell strings. Its core commands are:

| Operation | Command shape | Behavior |
| --- | --- | --- |
| discovery | `tart list --quiet`, `tart list` | Names come from quiet output; state is the last column in the tabular output. |
| image and VM creation | `tart pull IMAGE`, `tart clone IMAGE NAME` | Child status is checked and a non-success status becomes an error. |
| persistent resources | `tart set NAME --cpu N --memory MB` and `tart set NAME --disk-size GB` | CPU and memory are persistent; disk resizing is delegated and may only grow the disk. |
| runtime | `tart run [args] NAME` | The command is detached; `--no-graphics` is used for headless mode. |
| networking | `tart ip NAME` | Empty or failed output means that the IP is currently unknown. |

`state` is deliberately based on `tart list`, not on `tart ip`: a stopped VM can retain a stale DHCP lease, so `running` means the parsed list state is exactly `running`. `require_running` first checks that state and then requires a non-empty IP, producing distinct errors for “not running” and “running but no IP yet.” This is the readiness contract used by SSH-oriented operations.

Mount arguments are assembled only after command-layer security checks. A normal mount uses its host path; a `ro` mount receives the `:ro` suffix. A sanitized mount is redirected to the per-VM sync directory and is always read-only, so the guest never receives the original secret-bearing tree. Rosetta is added only when the stored guest OS is Linux and the setting is `yes`; the backend does not infer it from a macOS guest.

## vetu adapter: Linux and headless constraints

The vetu adapter follows the Tart-shaped lifecycle where the tools have the same contract: `vetu pull`, `clone`, `set`, `stop`, `delete`, `ip`, and `list`. It shares the list-state parser because vetu renders `Source Name Disk State` with state in the final column. Resource changes are persistent through `vetu set NAME --cpu N --memory MIB`; disk sizing uses the grow-only `--disk-size` operation.

Vetu's run contract is intentionally narrower than Tart's. Cloud Hypervisor guests are headless, networking remains the tool's default NAT, and `vetu run NAME` accepts no graphics, mount, or Rosetta flags. The adapter's `build_run_args` returns an empty vector, while the API gate rejects unsupported requested features with explicit errors. Host mounts, secrets, provisioning, SSH, and `exec` therefore use the ordinary network/SSH path rather than pretending vetu has a mount or exec subcommand.

## Detached execution and runtime probes

`start` performs the same sequence for either implemented backend: require the binary, load the VM's OS and persistent resources, re-check every mount's security policy, refresh sanitized copies, ask the API to build backend arguments, append the VM name, and refuse an already-running VM. It prints the backend-specific command description, starts the process, records its PID, and polls the backend IP until the configured timeout. A timeout warns with the VM log path and returns a non-zero command result; it does not claim the VM is ready.

Both adapters open/truncate the VM log, send stdout and stderr to it, close stdin, and create a new process group with `process_group(0)`. The parent returns the child PID without waiting. This prevents terminal signals from reaching the VM process, keeps output available in the log, and avoids leaving a zombie when the detached child exits. The PID file is owned by the state layer; the backend owns only process creation.

Run mode is a live process probe, not a guess from the PID file. The API first requires the backend-reported state to be `running`, then passes host `ps` lines to the selected adapter. Tart matches a command containing `tart run` whose final argument is the VM name; `--no-graphics` means `Headless`, otherwise `Gui`. Vetu matches `vetu run NAME` and always reports `Headless`. Host argument syntax comes from `platform::ps_cmd_args`: BSD-style arguments on macOS and procps-style arguments elsewhere.

## Platform ownership and safe extension

`GuestOs` centralizes aliases (`mac` and `win`), canonical configuration spellings, guest mount roots, guest host paths, and the Linux-only `supports_rosetta` capability. `HostOs` centralizes compile-time host detection, protected system zones, home-directory lookup, and process-list syntax. Commands should use these functions instead of embedding OS paths or choosing host defaults themselves.

To add a backend safely, add a `BackendKind` parse/serialization value, implement every `Backend` operation, select it in `backends::select`, and add explicit guest and run-capability policy in `api.rs`. Then add focused tests for command argument assembly, list-state parsing, process-mode detection, capability rejection, and reserved-backend behavior before exposing the configuration value. Keep unsupported combinations fail-closed and ensure `create` gates them before cloning or writing state. The relevant unit tests live beside `backends/mod.rs`, `backends/tart.rs`, `backends/vetu.rs`, `api.rs`, and `platform.rs`; lifecycle coverage should also exercise the `start` ordering and timeout behavior described in [test strategy](../testing/test-strategy.md).
