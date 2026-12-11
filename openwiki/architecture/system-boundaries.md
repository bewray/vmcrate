---
type: architectural concept
title: System Boundaries and Runtime Architecture
description: Describes vmcrate’s execution path from clap argument parsing through context construction, command adapters, domain services, the backend-neutral VM API, hypervisor implementations, persistent state, and process exit handling. Use it to locate safe extension points and understand where backend and operational policies belong.
tags: [architecture, runtime, boundaries, hypervisor, cli]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-a8bf68db7124bfa9dc17f846
    resource: repo://src/api.rs
  - id: openwiki-source-e135e44b3250fb12344456ab
    resource: repo://src/backends/mod.rs
  - id: openwiki-source-c38906bbfa9e9c69417b11b5
    resource: repo://src/cli.rs
  - id: openwiki-source-988f67e555bdadbbf4a5f0fc
    resource: repo://src/commands/mod.rs
  - id: openwiki-source-2a737474d86fc75cc9d9694f
    resource: repo://src/config.rs
  - id: openwiki-source-c6ae355b5354c6e7e9c4bdbe
    resource: repo://src/ctx.rs
  - id: openwiki-source-b55a21a31ede1b56cd31a6a6
    resource: repo://src/main.rs
  - id: openwiki-source-03e83d53810c2b47aee3578a
    resource: repo://src/state.rs
  - id: openwiki-source-a39b84444fc0799fa9877689
    resource: repo://tests/cli.rs
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# System Boundaries and Runtime Architecture

`vmcrate` is a thin command-line binary over a library-shaped crate. Its central
boundary is deliberately one-way: CLI adapters and domain code call the
backend-neutral functions in `src/api.rs`; they do not call `backends::tart` or
another hypervisor implementation directly. The implementation is hidden behind
the `Backend` trait and selected from configuration.

## Supported runtime flow

```mermaid
flowchart TD
    A["argv"] --> B["clap Cli::parse"]
    B --> C["Ctx::from_env"]
    C --> D["config load: defaults, TOML, VMCRATE env"]
    C --> E["State ensure: state and log directories"]
    B --> F["commands::dispatch"]
    F --> G["command adapter"]
    G --> H["domain modules and policy"]
    H --> I["src/api.rs backend-neutral API"]
    I --> J["backends::select"]
    J --> K["Backend implementation"]
    K --> L["hypervisor process or host probe"]
    H --> M["State files and logs"]
    K --> M
    F --> N["Result exit code"]
    N --> O["main prints errors and process exits"]
```

*The diagram shows the supported call and dependency flow; callers cross the
hypervisor boundary only through `src/api.rs`.*

## Entrypoint and process lifecycle

`src/main.rs` owns process-level concerns. `clap::Parser` parses the top-level
flags and subcommand into `cli::Cli`; `Ctx::from_env()` then loads configuration
and creates the state and log directories. Logging is initialized after context
construction, with verbosity and quietness taken from the global flags. A
failure to initialize file logging is downgraded to a warning, so it does not
prevent the command from running. The interface locale is initialized once
before dispatch.

`commands::dispatch` matches the `cli::Cmd` enum exhaustively and forwards each
variant to a focused command adapter. Adapters return `Result<i32>`: success
carries the command’s shell exit code, while an error propagates to `main`.
There is one process exit point (`std::process::exit(run())`) and one general
error-printing boundary (`ERROR: ...`), which keeps library and command code
from terminating the process or duplicating error formatting. A successful
command can still intentionally return a non-zero code (for example, a
lifecycle operation whose requested condition was not reached).

Adding a CLI variant therefore has two obligations: define its clap shape in
`src/cli.rs`, then handle it in the exhaustive match in
`src/commands/mod.rs`. The command adapter should orchestrate work rather than
become a second backend or state layer.

## Context, configuration, and naming

`Ctx` is the shared execution context containing `Config` and `State`. The
configuration loader applies defaults, then `~/.config/vmcrate/config.toml`,
then `VMCRATE_*` environment variables, with later sources overriding earlier
ones. It also resolves the backend, locale, guest defaults, mount/security
policy, wait time, and state directory (by default `~/.vmcrate`).

`Ctx::from_env()` wires the configured VM-name prefix into `State` and calls
`State::ensure()`. Commands should use `Ctx::normalize_name()` for user-provided
VM names: it adds the configured prefix and performs the security validation
before a name can reach state paths or guest commands. `Ctx::require_running()`
is the shared precondition for operations that need a running VM with an IP;
it delegates that check to the API layer rather than duplicating backend logic.

This makes context construction an early failure boundary: invalid configuration,
state-directory setup errors, and invalid names fail before command-specific
work or VM mutation begins.

## Command and domain layers

The command modules are CLI adapters for operations such as create, start,
restart, remote execution, mounts, provisioning, compose, and networking. They
translate clap-owned values into domain calls and coordinate user interaction,
state updates, and API calls. Reusable concerns remain in internal domain
modules such as `state`, `security`, `mounts`, `ssh`, `secrets`, `provision`, and
`compose`; these modules are `pub(crate)` implementation details of the crate.

The public crate root exposes `api`, `backends`, `cli`, `commands`, `config`,
`ctx`, `state`, and operational support modules, while lower-level helpers stay
crate-private. The important architectural rule is not merely module naming:
new callers must use the stable, backend-neutral API surface instead of
importing a concrete backend to get at a missing operation.

## The backend-neutral API boundary

`src/api.rs` is the VM operation vocabulary used above the hypervisor layer. It
provides operations for backend availability and version, listing and existence,
state/running/IP queries, pull and clone, resource and disk settings, quiet stop
and delete, detached runs, run-mode detection, and run-argument assembly.
`require_running()` centralizes the “running and has an IP” contract.

Each API operation obtains the configured backend through one private admission
function and delegates to the `Backend` trait. The API also owns cross-backend
capability checks that affect safe command construction: for example, the Vetu
path rejects GUI windows, host mounts, and Rosetta, and guest OS support is
checked before VM state is created. This keeps capability policy at the seam
rather than scattering it across command adapters.

`build_run_args()` is intentionally an assembly operation: security checks are
expected to have happened before it, and the backend supplies the command-line
shape. `detect_run_mode()` first requires the shared “running” state, then lets
the selected backend interpret host process lines. These divisions keep
host-process details and hypervisor command syntax out of ordinary callers.

## Backend selection and hypervisor implementations

`src/backends/mod.rs` defines the `Backend` contract. Implementations receive
`Config` rather than owning mutable global settings; the backends are effectively
stateless adapters over external tools. The trait covers discovery, lifecycle,
resource changes, detached process startup, run-mode detection, and argument
assembly.

`BackendKind` parses the `BACKEND` configuration value. `tart` is the default
and maps to the Tart implementation; `vetu` maps to its implementation for
Linux-host virtualization. `avf` and `qemu` are recognized configuration values
but `select()` rejects them at the single admission point with a clear
unsupported-backend error. This is a fail-closed extension boundary: adding a
backend requires implementing the trait and wiring selection, rather than
silently falling back to Tart.

Detached backend runs own their process group, redirect output to the VM log,
return the child PID, and do not wait in the parent. The API therefore exposes
lifecycle control without making the command process a supervisor. Stop and
delete are explicitly best effort in the trait and API; callers must not treat
those quiet cleanup attempts as equivalent to a verified successful mutation.

## Persistent state and lifecycle ownership

`State` owns the filesystem naming convention under the configured state
directory. Per-VM records include `<name>.conf` for key/value metadata,
`<name>.mounts` for mount records, `<name>.pid` for the detached run process, and
`logs/<name>.log` for backend output. It also provides locations for SSH keys,
sanitized mount sync copies, temporary provisioning scripts and markers, secrets,
and provisioning logs.

The state directory is created during context construction, while command
adapters and domain modules own the appropriate later transitions. The backend
registry remains authoritative for hypervisor existence and live status; local
state stores the metadata needed by commands and operators. In particular, the
API documents that an IP query can retain a stale DHCP lease after stop, so
status checks use the backend’s honest list state rather than treating an IP as
proof that a VM is running.

For the detailed file formats and persistence lifecycle, see [VM State and
Persistence](vm-state-and-persistence.md). Backend-specific behavior is covered
in [Hypervisor Backends](../integrations/hypervisor-backends.md).

## Failure and extension guidance

- Fail early through `Ctx::from_env()` for configuration, directory, and name
  errors; do not recreate configuration loading in a command.
- Keep backend-neutral behavior in `src/api.rs` and backend command syntax in a
  `Backend` implementation. Callers should never depend on Tart or Vetu
  internals directly.
- Preserve fail-closed capability checks before state creation or process
  launch. Unsupported guest/backend combinations should be explicit errors,
  not best-effort execution.
- Return contextual `Result` errors upward. Only `main` formats the final
  process-level error and converts it to exit code `1`; do not call `exit` from
  a library or command adapter.
- Treat detached-process logs and PID/state files as lifecycle coordination
  artifacts, not as proof by themselves that a VM is currently running; query
  the backend through the API when current status matters.

The most relevant focused tests are the backend-selection tests in
`src/backends/mod.rs` (recognized kinds, default selection, and fail-closed
reserved kinds) and the API tests in `src/api.rs` (reserved backend failures and
capability behavior). CLI integration tests in `tests/cli.rs` exercise the
observable boundary: parsing, dispatch logging, command exit behavior, and
external-tool shims without coupling callers to a concrete backend module.

For configuration precedence, diagnostics, and operator-facing behavior, see
[Configuration and Diagnostics](../operations/configuration-and-diagnostics.md).
