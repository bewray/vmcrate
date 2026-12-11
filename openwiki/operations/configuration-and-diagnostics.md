---
type: operational configuration guide
title: Configuration, Logging, and Operational Diagnostics
description: Reference for vmcrate's effective configuration, backend and platform defaults, state layout, logging and audit behavior, and safe diagnostic and recovery procedures. Use it to interpret `info`, `ps`, and `logs` output without exposing secrets.
tags: [configuration, diagnostics, logging, operations, security]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-e135e44b3250fb12344456ab
    resource: repo://src/backends/mod.rs
  - id: openwiki-source-c38906bbfa9e9c69417b11b5
    resource: repo://src/cli.rs
  - id: openwiki-source-43469bbe0ad12818560bf051
    resource: repo://src/commands/info.rs
  - id: openwiki-source-e5b885563d315e4a9e4cb247
    resource: repo://src/commands/logs.rs
  - id: openwiki-source-8a9611dfdfc1252bcdd3095a
    resource: repo://src/commands/ps.rs
  - id: openwiki-source-2a737474d86fc75cc9d9694f
    resource: repo://src/config.rs
  - id: openwiki-source-c6ae355b5354c6e7e9c4bdbe
    resource: repo://src/ctx.rs
  - id: openwiki-source-0db902c87418400da78653df
    resource: repo://src/logging.rs
  - id: openwiki-source-e75a464dfb0e4005755d8562
    resource: repo://src/platform.rs
  - id: openwiki-source-35a37808e7036baecc52bf27
    resource: repo://src/ssh.rs
  - id: openwiki-source-03e83d53810c2b47aee3578a
    resource: repo://src/state.rs
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# Configuration, Logging, and Operational Diagnostics

This page describes the operator-facing control plane: how configuration becomes an execution context, where state and logs live, what the inspection commands actually test, and how to recover without deleting evidence or disclosing credentials. For VM lifecycle and persistence ownership, see [VM state and persistence](../architecture/vm-state-and-persistence.md); for backend selection, see [Hypervisor backends](../integrations/hypervisor-backends.md).

## Effective configuration

At startup, vmcrate loads values in increasing strength:

1. Built-in defaults.
2. `~/.config/vmcrate/config.toml`, if it exists.
3. `VMCRATE_*` environment variables. An empty environment value is ignored by the loader; a non-empty value wins over the file and defaults.

TOML keys are case-insensitive at the top level. One-level tables are flattened, so `[image] linux = "..."` becomes `IMAGE_LINUX`; arrays are joined with the separator expected by the corresponding setting. Environment variables use the `VMCRATE_` prefix, for example `VMCRATE_BACKEND` and `VMCRATE_STATE_DIR`. OAuth fields are dynamic: `VMCRATE_OAUTH_GITHUB_CLIENT_ID` becomes `OAUTH_GITHUB_CLIENT_ID`.

A minimal file might be:

```toml
backend = "tart"
locale = "en"
vm_name_prefix = "sandbox-"
default_os = "macos"
allowed_mount_roots = ["/Users/me/Dev"]
secret_policy = "deny"
ip_wait_seconds = 180

[image]
macos = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
linux = "ghcr.io/cirruslabs/ubuntu:latest"
```

The principal defaults are:

| Setting | Default | Operational meaning |
|---|---|---|
| `BACKEND` | `tart` | Hypervisor implementation. Tart supports macOS and Linux guests on macOS; vetu supports Linux guests on Linux. `avf` and `qemu` are reserved and fail closed. |
| `TART_BIN` / `VETU_BIN` | `tart` / `vetu` | Backend executable, when that backend is selected. |
| `STATE_DIR` | `~/.vmcrate` | Host state root. |
| `VM_NAME_PREFIX` | `sandbox-` | Added to short names unless already present. |
| `IMAGE_MACOS` | `ghcr.io/cirruslabs/macos-tahoe-base:latest` | Default macOS (and currently Windows-mapped) image. `DEFAULT_IMAGE` remains the legacy macOS fallback. |
| `IMAGE_LINUX` | `ghcr.io/cirruslabs/ubuntu:latest` | Default Linux image. |
| `DEFAULT_OS` | `macos` | Guest OS for creation. Windows is reserved and rejected by guest validation. |
| `DEFAULT_SSH_USER` / `DEFAULT_SSH_PASSWORD` | `admin` / `admin` | Creation-time guest credentials. Treat the password as sensitive; never put it in a command line or diagnostic paste. |
| `DEFAULT_CPU` / `DEFAULT_MEMORY_MB` / `DEFAULT_DISK_GB` | `4` / `4096` / `60` | New-VM resource defaults. |
| `ALLOWED_MOUNT_ROOTS` | `$HOME/Dev` | Colon-separated host roots eligible for mounts; security-zone and state/secrets checks still apply. |
| `IP_WAIT_SECONDS` | `180` | Time allowed for a start operation to obtain an IP. |
| `SECRET_POLICY` / `SECRET_SCAN_DEPTH` | `deny` / `4` | Secret-like mount content is denied by default; `warn` permits with a warning. Scan depth controls the scan. |
| `SECRET_PATTERNS` | `.ssh .aws .gnupg .kube .docker .netrc .npmrc .pypirc .env .env.* .git-credentials .pgpass id_rsa* id_ed25519* id_ecdsa* *.pem *.p12 *.pfx *.ppk *.keystore *.jks *.ovpn credentials* secrets*` | Whitespace-separated secret filename patterns. |
| `SSH_CONFIG_SYNC` | `yes` | Whether sandbox Host entries are automatically maintained in `~/.ssh/config`. Accepts `yes`/`no`, `true`/`false`, or `1`/`0`. |
| `LOCALE` | `LANG`-derived (`ru*` gives Russian, otherwise English) | User-facing language; explicit values are `en` or `ru`. |

Invalid backend, locale, policy, numeric, or boolean values fail during configuration resolution rather than being silently accepted. The config object is then paired with a state object by `Ctx::from_env`; that step creates the state root and its `logs` directory before commands run.

```mermaid
flowchart TD
    D["Built-in defaults"] --> T["config.toml"]
    T --> E["VMCRATE_* environment"]
    E --> V["Validate and resolve Config"]
    V --> C["Ctx with Config and State"]
    C --> Q["Command"]
    Q --> B["Backend API"]
    Q --> S["State files and logs"]
```

This flow shows the precedence and the boundary at which resolved configuration is joined to persistent state.

## Backend and platform behavior

The command layer calls the backend abstraction rather than invoking a hypervisor directly. `tart` is the current default and supports macOS and Linux guests on a macOS host. `vetu` is implemented for Linux hosts and Linux guests; its vmcrate path is headless and rejects host directory mounts and Rosetta. `avf` and `qemu` parse as reserved configuration values but are rejected at backend selection; an unknown backend is rejected earlier.

Platform rules also affect diagnostics: host process inspection uses macOS/BSD or Linux/procps argument forms, mount safety uses host-specific protected system zones, and guest shared-folder roots are `/Volumes/My Shared Files` for macOS and `/mnt/shared` for Linux. Windows guest paths are provisional, while `validate_guest_os` currently rejects Windows. These are reasons not to infer a failure from a path copied from another host or guest platform.

## State directory and file ownership

Unless `VMCRATE_STATE_DIR` changes it, the state root is `~/.vmcrate`. `State::ensure` creates the root and `logs/`; individual operations create their own subordinate paths as needed.

```text
$STATE_DIR/
├── <name>.conf                 VM metadata and SSH password; mode 0600
├── <name>.mounts               host, alias, and mount flags
├── <name>.pid                  detached hypervisor process ID
├── id_ed25519_sandbox          shared sandbox SSH private key
├── id_ed25519_sandbox.pub      shared sandbox SSH public key
├── logs/
│   ├── <name>.log              hypervisor run output
│   ├── <name>.provision.log    provisioning output
│   ├── vmcrate.YYYY-MM-DD.log  application diagnostics
│   └── audit.log               security and lifecycle decisions
├── sync/<name>/<alias>/         sanitized mount copies
├── tmp/                         materialized step-script scratch space
├── provisioned/<name>/          idempotent provision markers
├── secrets/<name>/<KEY>         host secret files; mode 0600
└── oauth/<name>/<provider>.json host-only OAuth tokens; mode 0600
```

The `.conf` file is private because it contains SSH credentials. Secret values and OAuth refresh tokens remain host-side; secret delivery uses `scp` into `~/vmcrate-secrets` with restrictive permissions, and OAuth delivery is short-lived. Do not mount `$STATE_DIR`, `secrets`, or `oauth` as a workaround. Mount policy explicitly denies those sensitive areas and system zones. See [Mounts and secret boundaries](../security/mounts-and-secret-boundaries.md).

Name-bearing commands normalize a short name with `VM_NAME_PREFIX` and validate it before using it in paths or guest commands. A stale `.pid` or a hand-edited `.conf` is not proof that a VM is running: backend status is authoritative for runtime state, while state files carry vmcrate metadata.

## Logging, redaction, and audit

There are three distinct useful log views:

- **Application diagnostics:** `$STATE_DIR/logs/vmcrate.YYYY-MM-DD.log`. This daily-rotated file keeps the vmcrate debug stream and retains 14 days of matching daily files.
- **Hypervisor output:** `$STATE_DIR/logs/<name>.log`. This is the detached backend process's stdout/stderr and is the first place to inspect a start or run failure.
- **Audit trail:** `$STATE_DIR/logs/audit.log`. Security-relevant decisions are appended as one-line `timestamp event subject detail` records. Audit files are opened with mode `0600`.

Both stderr events and the application file pass through the secret redaction filter. Audit fields are additionally collapsed to one line, so a newline in an input cannot forge another audit record. Redaction is defense in depth, not permission to paste logs containing paths, names, or token metadata into a public issue.

Verbosity is controlled independently for human-facing output and diagnostics:

- Default stderr level: warnings and errors.
- `-v`: debug stderr; `-vv`: trace stderr.
- `-q`: errors only on stderr.
- `RUST_LOG` overrides the CLI-selected stderr filter when non-empty.
- The file layer remains at `vmcrate=debug` regardless of `-q`; it is therefore the preferred source for diagnosis after a quiet scripted run.

If logging initialization cannot create the log directory or open the rotating file, vmcrate warns and continues where possible. Do not interpret absence of an application log as proof that no operation occurred; inspect the terminal result and backend log as well.

## Diagnostic probes

### `vmcrate info NAME`

`info` is read-only with respect to the VM and prints the metadata view: normalized name, guest OS, base image, backend-reported state, IP only when the state is `running`, CPU/memory/disk, SSH user, mounts, secret **names and count** (never values), authorized OAuth provider names, and provision-marker count. A blank or unavailable state/IP is rendered as `-`; a stopped VM intentionally has no IP probe. Use it to compare persistent metadata with live backend state.

### `vmcrate ps`

`ps` requires the selected backend and enumerates `.conf` files in the state directory. It reports OS from metadata, live backend state, an IP only for a running VM, and mount count. Thus a VM can appear in `ps` because its metadata remains while the backend no longer has it; treat that as state drift and investigate before removing files.

### `vmcrate logs NAME`

`logs` reads the per-VM `<name>.log` and prints only its last 50 lines. A missing file is an actionable error, not an empty successful result. For full application behavior, use the dated `vmcrate.*.log`; for provisioning, use `<name>.provision.log`.

### `vmcrate pull IMAGE`

`pull` validates the backend before requiring an image argument and asks the backend to download the image into its local cache. It does not create VM state. Use it to separate image/network/cache failures from clone, boot, or SSH-readiness failures.

### SSH readiness

An IP lease does not mean `sshd` is listening. Password-based SSH operations wait for TCP port 22 for 180 seconds by default, controlled by `VMCRATE_SSH_READY_TIMEOUT_SECONDS`; `0` disables this probe (intended for fake-backend tests). If the timeout expires, inspect the guest image's SSH service and credentials, then the hypervisor log. A port refusal is different from an authentication failure; do not “fix” either by printing or rotating secrets blindly.

## Failure interpretation and safe recovery

| Observation | Likely boundary | Safe next step |
|---|---|---|
| Config error naming `BACKEND`, `LOCALE`, `SECRET_POLICY`, or a numeric setting | Resolution rejected an invalid value | Correct the highest-precedence source, then rerun; check `VMCRATE_*` before editing the TOML. |
| `backend ... is not supported yet` | A reserved backend reached backend selection | Set `BACKEND=tart` for the supported path; do not assume installing a different CLI activates an unimplemented backend. |
| `VM ... not found` | Missing metadata `.conf`, often a name-prefix mismatch | Retry with the short name expected by `VM_NAME_PREFIX`; compare the normalized name and state directory before recreating. |
| `info` has metadata but blank state/IP | Backend cannot report the VM or it is not running | Run `ps`, inspect the dated application log, and inspect `<name>.log`; do not delete `.conf` first. |
| `logs NAME` reports no file | The detached run log was never created, was moved, or the name is wrong | Verify `$STATE_DIR`, normalized name, and backend start errors. |
| IP exists but SSH readiness times out | Guest boot/`sshd` or network readiness problem | Inspect `<name>.log`, guest image SSH configuration, and configured user; only then adjust the timeout. |
| Mount denied or secret scan warns | Path is outside the allowlist, in a protected system zone, or matches a secret pattern | Use a non-sensitive project path or an explicit reviewed `warn` policy; never mount the state, secret, OAuth, or system directories. |
| Audit or application log lacks expected lines | Logging initialization or permissions failed | Preserve terminal output, check state-directory ownership/permissions, and retry after correcting them; do not lower redaction or expose secret values. |

Recovery should preserve evidence. First capture `vmcrate info NAME`, `vmcrate ps`, the relevant tail from `vmcrate logs NAME`, and a redacted excerpt of the dated application log. Stop/restart the VM using lifecycle commands rather than killing a process based only on a stale `.pid`; the backend owns the truth about whether it is running. If metadata is clearly orphaned, remove it only after confirming the backend no longer has the VM and that no mounts, secrets, OAuth authorizations, or provision state must be retained. Recreate only after correcting the underlying configuration or image problem.

For changes that affect persistence semantics or cleanup ordering, consult [VM state and persistence](../architecture/vm-state-and-persistence.md). For test expectations around fake backends, SSH probes, logging, and configuration precedence, see [Test strategy](../testing/test-strategy.md).
