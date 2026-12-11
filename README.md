# vmcrate

<p align="center"><img src="docs/assets/vmcrate-mascot.png" alt="vmcrate mascot — a bobtail squid" width="160"></p>

**VM sandboxes for development and AI-agent work.** Run isolated macOS or Linux guests on a macOS host with Tart, or Linux guests on a Linux host with vetu. Share only selected project directories, deliver secrets separately, and manage repeatable multi-VM projects from the CLI.

> [Русская версия](README.ru.md) · [User and operator wiki](wiki/README.md) · [User cases and live verification](USER_CASES.md)

[![Rust](https://img.shields.io/badge/Rust-CLI-orange?logo=rust)](https://www.rust-lang.org/) [![Tart](https://img.shields.io/badge/Tart-macOS%20host-blue?logo=apple)](https://tart.run/) [![Tart guests](https://img.shields.io/badge/Tart%20guests-macOS%20%2B%20Linux-blue)](https://tart.run/) [![vetu](https://img.shields.io/badge/vetu-Linux%20host-yellow?logo=linux)](https://github.com/openai/vetu) [![vetu guests](https://img.shields.io/badge/vetu%20guests-Linux-yellow)](https://github.com/openai/vetu)

## What it does

- Creates, starts, inspects and removes guest VMs from the terminal.
- Shares explicitly allowed host folders; sanitized mounts provide a filtered read-only copy.
- Keeps secret values out of command arguments and delivers them to guests over SSH/SCP.
- Runs idempotent provisioning scripts and builds reusable VM images from `Sandboxfile.yaml`.
- Coordinates related VMs using compose files, dependency ordering, profiles and guest networking.
- Records application logs and security decisions in an audit log.

## Host and guest support

| Host | Backend | Guests | Current limitations |
|---|---|---|---|
| macOS 13+ on Apple Silicon | [Tart](https://tart.run) 2.x | macOS, Linux | Windows guest is not supported. |
| Linux | [vetu](https://github.com/openai/vetu) | Linux | No host directory mounts, GUI or Rosetta through vmcrate. |
| Linux with Tart installed | [Tart](https://tart.run) 2.x | macOS, Linux | Adapter permits selection; Linux/Tart runtime was not live-verified here. |
| Windows | — | — | QEMU backend is reserved, not implemented. |

The configuration selects a default backend; each Compose service can override it with `backend: tart` or `backend: vetu`. The plan validates each service against the current host before mutation. Linux is admitted by both the Tart and Vetu adapter checks, so Compose can plan a mixed backend project there; the mixed path has shim-based CI coverage but no live Linux VM run. Managed peer networking (`links`, `compose net`, `net pair`) requires Tart endpoints on the shared NAT network; cross-backend links are rejected before VM creation. vmcrate does not configure Linux bridges or guest routing for vetu; its default network is host-local. Nested virtualization depends on the host and hypervisor.

Compose services can select their own backend when the selected adapter is supported on that host. The legacy names `microvm`, `micro-vm` and `microsandbox` still resolve to Vetu; they do not select a separate microVM runtime. A standalone microVM SDK was evaluated but is not integrated as a supported backend. `apple` aliases reserved `avf`; `qwen` is not recognized.

OpenVMM is reserved for future integration. Its name is recognized, but VM operations fail closed until the runtime and guest-agent contract is implemented and verified.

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

On Linux, install vetu and follow its host setup for `/dev/kvm` access and required capabilities. Install `ssh`, `scp` and `expect`; `rsync` is needed for sanitized mounts (which are currently Tart-only). Linux defaults to vetu and Linux guests; set `backend = "vetu"` explicitly only when overriding the host default. See [Vetu installation](https://github.com/openai/vetu/blob/main/INSTALL.md) and the [configuration guide](wiki/configuration-and-troubleshooting.md).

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

CPU and memory are applied at each `start`; disk sizing is requested just after cloning. Both supported backends can grow a cloned disk but cannot shrink it. If the requested size is smaller than the base image disk, vmcrate warns and the guest keeps the base disk size.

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

Default state is `~/.vmcrate`; set `VMCRATE_STATE_DIR` to change it. `vmcrate doctor --name NAME` performs bounded, read-only backend and operation-journal checks for one VM. It reports unfinished intent without deciding whether it is active or interrupted, and does not reconcile or repair operations. `vmcrate info NAME`, `vmcrate logs NAME`, `-v`/`-vv`, and `RUST_LOG` also help diagnose a guest. Security events are in `"${VMCRATE_STATE_DIR:-$HOME/.vmcrate}"/logs/audit.log`. See the [doctor contract](docs/sandbox/recovery-contract.md).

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
