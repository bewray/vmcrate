---
type: quickstart guide
title: vmcrate Quickstart and Task Map
description: Install vmcrate, initialize its host state, and run a first isolated VM. Use the task map to route implementation and operational questions to the architecture, lifecycle, security, configuration, integration, and testing pages.
tags: [quickstart, task-map, vmcrate, cli]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
  - id: openwiki-source-c38906bbfa9e9c69417b11b5
    resource: repo://src/cli.rs
  - id: openwiki-source-540e89778c123a43201880d9
    resource: repo://src/commands/init.rs
  - id: openwiki-source-2a737474d86fc75cc9d9694f
    resource: repo://src/config.rs
  - id: openwiki-source-c6ae355b5354c6e7e9c4bdbe
    resource: repo://src/ctx.rs
  - id: openwiki-source-b55a21a31ede1b56cd31a6a6
    resource: repo://src/main.rs
  - id: openwiki-source-daba8a066bcec16a07b0f705
    resource: repo://wiki/getting-started.md
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# vmcrate Quickstart and Task Map

vmcrate manages isolated VM sandboxes for development and AI-agent work. The CLI shares only explicitly admitted host directories, keeps secrets on the host until delivery, and supports single-VM and compose workflows. Start here for a working sandbox; then follow the map for the subsystem you need to change or operate.

## 1. Install and initialize

Choose a host/backend before configuring anything:

- **macOS 13+ on Apple Silicon:** install Tart 2.x and the system SSH tools. Tart can run macOS or Linux guests.
- **Linux:** install vetu and its SSH prerequisites. vetu supports Linux guests and does not provide vmcrate host-directory mounts, GUI, or Rosetta support.

From a source checkout, install the user binary and initialize it:

```bash
scripts/install.sh --user
vmcrate init
```

Put `~/.local/bin` on `PATH` if necessary. `vmcrate init` verifies the configured backend, reports its version, creates the Ed25519 sandbox SSH key with `ssh-keygen` when absent, and prints the configured mount whitelist. It is safe to rerun: an existing key is retained.

Configuration is loaded with the precedence **built-in defaults → `~/.config/vmcrate/config.toml` → `VMCRATE_*` environment variables**. The default state directory is `~/.vmcrate`; use `VMCRATE_STATE_DIR` to relocate it. On Linux, select vetu with `backend = "vetu"` or `VMCRATE_BACKEND=vetu`. Keep the configured `allowed_mount_roots` broad enough for projects you intend to share; the default is `~/Dev`.

## 2. Run a first VM

The smallest useful lifecycle is create, start, install the sandbox key, use SSH, then stop and remove:

```bash
vmcrate create dev --os macos --mount ~/Dev/myproject:work
vmcrate start dev
vmcrate keyinstall dev
vmcrate exec dev uname -m
vmcrate ssh dev
vmcrate stop dev
vmcrate rm dev -f
```

Use `--os linux` for a Linux guest on Tart, or the Linux guest default on vetu. The first image pull can take several gigabytes. `create` clones the selected base image and records VM metadata; `start` runs headless by default and waits for a DHCP IP; `keyinstall` is a one-time guest operation. DHCP readiness does not guarantee that SSH is listening, so password-based startup operations wait for port 22 before connecting. After key installation, `exec` and interactive `ssh` use the sandbox key.

A mount is an explicit host-to-guest share, not an implicit view of the host. Add more mounts with, for example:

```bash
vmcrate mount dev add --path ~/Dev/app:work --path ~/Dev/spec:spec:ro
```

If a mount is rejected, check the allowed roots and mount-security rules rather than bypassing them. The VM name supplied to commands is normalized with the configured `sandbox-` prefix by default and is validated before it can reach the state directory or guest shell.

```mermaid
flowchart TD
    install["Install backend and vmcrate"] --> init["vmcrate init"]
    init --> create["create with explicit mounts"]
    create --> start["start and wait for IP"]
    start --> key["keyinstall once"]
    key --> use["exec or ssh"]
    use --> stop["stop or restart"]
    stop --> remove["rm when finished"]
```

This is the normal single-VM control flow; compose and provisioning add orchestration after creation.

## 3. Common next actions

- **Inspect and diagnose:** `vmcrate ps`, `vmcrate info dev`, `vmcrate logs dev`; add `-v` or `-vv` for stderr detail. The full log and security audit trail live below `$STATE_DIR/logs/`.
- **Deliver a secret without putting its value in argv:** `printf '%s' "$NPM_TOKEN" | vmcrate secret dev set NPM_TOKEN`, then `vmcrate secret dev push --key NPM_TOKEN`.
- **Repeat guest setup:** `vmcrate provision dev --script scripts/bootstrap.sh`; provisioning steps are designed to be idempotent.
- **Build an image:** `vmcrate build -f Sandboxfile.yaml`.
- **Run related VMs:** `vmcrate compose -f vmcrate-compose.yaml up`.
- **Refresh filtered read-only mounts:** `vmcrate sync dev`.

## Task map for maintainers and coding agents

Follow the page that matches the question, then return here when the change crosses boundaries:

| Question or task | Start here | What it covers |
|---|---|---|
| Where does a command go from clap to a backend and exit code? | [System boundaries and runtime architecture](architecture/system-boundaries.md) | CLI parsing, `Ctx`, command adapters, domain modules, backend-neutral API, persistence, and process exits. |
| What files and state must agree across create/start/stop/remove? | [VM state, files, and lifecycle invariants](architecture/vm-state-and-persistence.md) | Metadata, mounts, PIDs, logs, sync/provisioning markers, secret and OAuth stores, and reconciliation invariants. |
| How do I trace one VM from creation through remote access and removal? | [Single-VM lifecycle and remote access](workflows/vm-lifecycle.md) | Ordering, IP and SSH readiness, retries, key installation, copy/exec, restart, and cleanup boundaries. |
| How do compose, image builds, provisioning, and guest networking interact? | [Compose, image builds, provisioning, and VM networking](workflows/compose-build-provision-network.md) | Interpolation, profiles, dependency planning, `Sandboxfile` builds, idempotent steps, links, and trust pairing. |
| Is a mount or secret operation safe, and why was it denied? | [Mount admission, sanitization, and secret boundaries](security/mounts-and-secret-boundaries.md) | Canonical paths, allowed and denied roots, secret scanning, sanitized copies, audit decisions, and protected stores. |
| How are credentials stored, delivered, revoked, or wiped? | [Secrets and OAuth delivery](security/secrets-and-oauth.md) | Stdin/file ingestion, redaction, SCP delivery, wiping, PKCE loopback login, and short-lived guest tokens. |
| Which setting, log, backend, or probe explains a failure? | [Configuration, logging, and operational diagnostics](operations/configuration-and-diagnostics.md) | Precedence, backend/platform settings, state layout, verbosity, audit logs, `info`/`logs`, and recovery guidance. |
| What is the backend seam and what works on each host? | [Hypervisor backends and platform capabilities](integrations/hypervisor-backends.md) | Backend API, Tart/vetu behavior, guest capability gates, command construction, probes, and fail-closed reserved backends. |
| How do I change code without weakening guarantees? | [Testing, fakes, security regression, and E2E](testing/test-strategy.md) | Unit/integration boundaries, fake tools, CLI/security tests, gated real Tart E2E, formatting, lint, and test commands. |

The repository's older task pages remain useful command-oriented references: [install and first sandbox](../wiki/getting-started.md), [CLI reference](../wiki/cli.md), and [wiki index](../wiki/README.md). The OpenWiki pages above are the maintained implementation map; update this table whenever a domain page is added, removed, moved, or materially regrouped.

## Safe-change checklist

Before changing a command or workflow, identify its ownership in the map, preserve the backend distinction (host platform versus guest OS), and run the focused tests before the full checks:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The default tests use fake hypervisor and SSH tools. Real Tart end-to-end coverage is gated and requires `VMCRATE_E2E=1` plus a compatible cached image:

```bash
VMCRATE_E2E=1 cargo test --test e2e -- --nocapture
```
