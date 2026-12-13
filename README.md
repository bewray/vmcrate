# vmcrate

<p align="center"><img src="docs/assets/kraken.png" alt="vmcrate mascot — the kraken" width="160"></p>

**A general-purpose VM orchestrator for development, GUI desktops, and optional isolated agent sessions.** Full-VM tracks are Tart on macOS, vetu on Linux, and Hyper-V on Windows. The microVM runtime is a separate project, `vmicro`, consumed as a pinned binary; this repository does not claim live microVM support. Share selected project directories, deliver secrets separately, and manage repeatable multi-VM projects from the CLI.

> [Русская версия](README.ru.md) · [User and operator wiki](wiki/README.md) · [User cases and live verification](USER_CASES.md)

[![Rust](https://img.shields.io/badge/Rust-CLI-orange?logo=rust)](https://www.rust-lang.org/) [![Tart](https://img.shields.io/badge/Tart-macOS%20host-blue?logo=apple)](https://tart.run/) [![Tart guests](https://img.shields.io/badge/Tart%20guests-macOS%20%2B%20Linux-blue)](https://tart.run/) [![vetu](https://img.shields.io/badge/vetu-Linux%20host-yellow?logo=linux)](https://github.com/openai/vetu) [![vetu guests](https://img.shields.io/badge/vetu%20guests-Linux-yellow)](https://github.com/openai/vetu)

## What it does

- Creates, starts, inspects and removes guest VMs from the terminal, including GUI desktop VMs.
- Keeps GUI desktops, headless development and multi-VM projects as first-class modes; the isolated agent sandbox is opt-in.
- Lists host-aware sandbox profiles with `vmcrate sandboxes [--json]` and selects one with `create --sandbox NAME`.
- Shares explicitly allowed host folders; sanitized mounts provide a filtered read-only copy.
- Keeps secret values out of command arguments and delivers them to guests over SSH/SCP.
- Runs idempotent provisioning scripts and builds reusable VM images from `Sandboxfile.yaml`.
- Coordinates related VMs using compose files, dependency ordering, profiles and guest networking.
- Records application logs and security decisions in an audit log.

## Modes

vmcrate is VM-first: pick the mode that fits the work, and ignore the agent
features if you do not need them.

```bash
# Desktop VM with a window
vmcrate create desk --os macos --gui
vmcrate start desk
# Override the saved preference for a one-off headless start
vmcrate start desk --headless

# Headless development VM
vmcrate create dev --os linux
vmcrate start dev

# Multi-VM project
vmcrate compose -f vmcrate-compose.yaml up

# MicroVM runtime: separate vmicro project, consumed as a pinned binary

# Optional isolated agent session (host-mediated broker)
vmcrate run --kit codex --provider NAME --workspace ~/Dev/proj --name agent-1
```

`vmcrate sandboxes` lists backend/guest profiles and their capabilities,
including GUI. Agent-only commands (`run`, `--policy`, `--kit`, `--skill`,
`runs`) are additive and never replace normal VM lifecycle, mounts, secrets,
provisioning or compose workflows. See [workload modes](docs/architecture/workload-modes.md).

## Host and guest support

Full-VM tracks: Tart (macOS), vetu (Linux), and Hyper-V (Windows). The separate `vmicro` project owns microVM runtime functionality and is consumed as a pinned binary.

| Host | Backend | Guests | GUI | Current limitations and evidence |
|---|---|---|---|---|
| macOS 13+ on Apple Silicon | [Tart](https://tart.run) 2.x | macOS, Linux | Yes | Windows guest is not supported. Live-verified here: Ubuntu lifecycle smoke (clone/start/IP/stop/delete). |
| Linux | [vetu](https://github.com/openai/vetu) | Linux | No (headless-only) | No host directory mounts or Rosetta through vmcrate. Adapter is shim-tested; no live Linux run yet. |
| Linux with Tart installed | [Tart](https://tart.run) 2.x | macOS, Linux | Yes | Adapter permits selection; Linux/Tart runtime was not live-verified here (shim-tested only). |
| Windows | [Hyper-V](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/) (`hyperv`) | Windows, Linux | Yes (`vmconnect` Enhanced Session) | Adapter implemented, shim-tested only — no live Windows host yet. `hyperv-windows`/`hyperv-linux` sandbox profiles stay reserved until a live Windows host and the Windows-guest gate land. Host mounts are one-way push-copies at start (`host_mounts = limited`: no live sync, no sync-back, drive-letter sources unsupported); managed peer networking is rejected. |
| Any host | AVF (`apple` alias), QEMU | — | — | Reserved, not implemented; selection fails closed. |

The configuration selects a default backend; each Compose service can override it with `backend: tart`, `backend: vetu` or `backend: hyperv`. The plan validates each service against the current host before mutation. Managed peer networking (`links`, `compose net`, `net pair`) requires Tart endpoints on the shared NAT network; cross-backend links are rejected before VM creation. vmcrate does not configure Linux bridges or guest routing for vetu; its default network is host-local. Nested virtualization depends on the host and hypervisor.

Compose services can select their own backend when the selected adapter is supported on that host. `apple` aliases reserved `avf`; `qwen` is not recognized.

The Hyper-V adapter is **implemented and shim-tested only**; this is not live proof. No live Windows host run has happened yet. Windows compilation is verified (green MSVC cross-check, hard CI gate), which proves compilation, not behavior. The separate vmicro runtime is consumed as a pinned binary; this repository makes no live microVM claim. Full evidence labels: [support matrix](docs/support-matrix.md).

Release notes and validation limits: [0.1.0](docs/releases/0.1.0.md). Public versioning starts at 0.1.0; earlier internal candidates were superseded.

## Install

On macOS, install Tart and the system SSH tools, then build vmcrate:

```bash
brew install openai/tools/tart
scripts/install.sh --user
hash -r
command -v vmcrate && vmcrate --version      # expect vmcrate 0.1.0
cmp -s target/release/vmcrate "$(command -v vmcrate)" && echo "byte-identical"
vmcrate init
```

On Linux, install vetu and follow its host setup for `/dev/kvm` access and required capabilities. Install `ssh` and `scp`; `expect` is optional (vmcrate uses OpenSSH askpass natively and uses `expect` only when present). `rsync` is needed for sanitized mounts (which are currently Tart-only). Linux defaults to vetu and Linux guests; set `backend = "vetu"` explicitly only when overriding the host default. See [Vetu installation](https://github.com/openai/vetu/blob/main/INSTALL.md) and the [configuration guide](wiki/configuration-and-troubleshooting.md).

## Quick start on macOS/Tart

```bash
vmcrate create dev --os macos --mount ~/Dev/myproject:work
vmcrate start dev
vmcrate keyinstall dev
vmcrate exec dev uname -m
vmcrate ssh dev
vmcrate stop dev
vmcrate rm dev -f
```

`exec` treats each trailing command argument literally and preserves its boundary on POSIX guest shells. Use `vmcrate exec dev sh -c 'command with shell syntax'` when shell operators or expansion are intentional. See the [managed SSH transport contract](docs/sandbox/ssh-transport.md).

`create` prints the full VM name (`sandbox-dev`) and the guest mount path: macOS guests see shares under `/Volumes/My Shared Files/<alias>`, Linux guests under `/mnt/shared/<alias>` (mounted by `start`).

For a Linux guest on Tart, use `--os linux`. On a Linux host with vetu, Linux is the only supported guest OS. The first image pull may take several gigabytes.

On a Linux host, create a Linux VM with `vmcrate create dev`, then use the same `start`, `keyinstall`, `exec`, `stop` and `rm` commands. Linux defaults to vetu/Linux; host mounts are unavailable on that backend.

## VM resources and defaults

Set defaults in `~/.config/vmcrate/config.toml`; `vmcrate create` flags override them for one VM:

```toml
default_os = "macos"
default_cpu = 4
default_memory_mb = 4096
default_disk_gb = 60

[image]
macos = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
linux = "ghcr.io/cirruslabs/ubuntu:latest"
```

The built-in resource defaults are 4 vCPUs, 4096 MiB RAM and 60 GB disk. Guest OS defaults to macOS on Tart and Linux on vetu. Image defaults are selected by guest OS. Compose services inherit the configured backend unless they set `backend` individually. Override resources per VM with `--cpu`, `--memory` (MiB) and `--disk` (GB), for example:

```bash
vmcrate create worker --os linux --cpu 8 --memory 8192 --disk 120
```

CPU and memory are applied at each `start`; disk sizing is requested just after cloning. Tart, Vetu and Hyper-V can grow a cloned disk but cannot shrink it. If the requested size is smaller than the base image disk, vmcrate warns and the guest keeps the base disk size.

The equivalent environment defaults are `VMCRATE_DEFAULT_CPU`, `VMCRATE_DEFAULT_MEMORY_MB`, `VMCRATE_DEFAULT_DISK_GB` and `VMCRATE_DEFAULT_OS`. Compose entries can set `cpu`, `memory_mb` and `disk_gb`; omitted values use the global defaults. See the [configuration guide](wiki/configuration-and-troubleshooting.md).

## Common workflows

```bash
# Multiple mounts
vmcrate mount dev add --path ~/Dev/app:work --path ~/Dev/spec:spec:ro

# Secrets: the value is read from stdin
printf '%s' "$NPM_TOKEN" | vmcrate secret dev set NPM_TOKEN
vmcrate secret dev push --key NPM_TOKEN

# Provider keys are stored on the host and never passed as arguments
printf '%s' "$OPENAI_API_KEY" | vmcrate provider set openai-dev --kind openai --model MODEL_ID
vmcrate provider set local-fixture --kind local --port 8765 --model MODEL_ID
vmcrate provider list
```

`provider set --kind openai` rejects terminal input and reads a bounded key from piped or redirected stdin. The local Responses option stores no credential and only targets the explicit loopback port. `provider list` never displays key values. See the [provider and run contract](docs/sandbox/run-contract.md).

```bash
# Repeatable guest setup
vmcrate provision dev --script scripts/bootstrap.sh

# Project VMs and custom image
vmcrate compose -f vmcrate-compose.yaml up
vmcrate build -f Sandboxfile.yaml
```

The full command list is in [the CLI reference](wiki/cli.md); task-based walkthroughs are in [the wiki](wiki/README.md).

### Monitoring

`vmcrate events` searches the structured JSONL stream (`kind=egress` decisions today) with `--kind`, `--grep`, `--since 15m`, `--limit` and `--json`. `vmcrate tui` opens a live dashboard: `q` quit, `r` refresh, `j`/`k` move, `Enter` shows the selected VM's run log, `a` returns to events. Events are destination-scoped, so `--vm` matches the subject text, not a VM name.

## Security model

Mounts must be explicitly added and remain under configured `allowed_mount_roots` (default `~/Dev`). System paths and the vmcrate secret store are denied. Secret-looking files are rejected or warned about according to `secret_policy`; sanitized copies exclude configured secret patterns and are read-only. Secret values are not stored in argv or audit logs. See [mounts and security](wiki/mounts-and-security.md) and [secrets](wiki/secrets-and-oauth.md).

SSH host keys are pinned in `"${VMCRATE_STATE_DIR:-$HOME/.vmcrate}"/ssh_known_hosts` per VM name; changed keys are rejected, and `vmcrate rm` removes the pin. The first connection uses OpenSSH `accept-new`, so it trusts the first key seen. Run guests on a trusted host network.

### Host Docker access

Linux VMs can opt in to the selected host Docker context with `vmcrate docker enable NAME`; use `vmcrate docker disable NAME` to revoke access. The setting is off by default. The selected Docker context must point to a local Unix socket named `docker.sock`; TCP endpoints and non-Linux guests are rejected. vmcrate forwards that socket over the VM's pinned SSH connection to `/tmp/vmcrate-docker.sock` inside the guest. Set `DOCKER_HOST=unix:///tmp/vmcrate-docker.sock` in the guest to use it; the guest SSH server must allow remote Unix socket forwarding. This grants guest processes the host Docker daemon's authority, which commonly includes root-equivalent control of the host and potential access to host files. Enable it only for guests and workloads you trust. `info` reports whether access is enabled. The forward starts with the VM and is terminated on stop or removal.

## State and diagnostics

Default state is `~/.vmcrate`; set `VMCRATE_STATE_DIR` to change it. `vmcrate doctor --name NAME` performs bounded, read-only backend and operation-journal checks for one VM, plus advisory host hypervisor diagnostics (`host_check` lines: backend binaries, HVF/KVM posture, Hyper-V feature). It reports unfinished intent without deciding whether it is active or interrupted, and does not reconcile or repair operations. `vmcrate info NAME`, `vmcrate logs NAME`, `-v`/`-vv`, and `RUST_LOG` also help diagnose a guest. Security events are in `"${VMCRATE_STATE_DIR:-$HOME/.vmcrate}"/logs/audit.log`. See the [doctor contract](docs/sandbox/recovery-contract.md).

## Development

```bash
cargo test
VMCRATE_E2E=1 cargo test --test e2e -- --nocapture
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The default suite uses fake hypervisor/SSH tools. The gated E2E test uses real Tart and requires a cached compatible image. See [test coverage](wiki/testing.md) and [live user cases](USER_CASES.md).

## License

See [LICENSE](LICENSE) if present in this checkout.
