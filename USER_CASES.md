# User cases — vmcrate

This file describes end-user workflows and records what has actually been run. Commands follow the current CLI (`vmcrate <command> --help` is authoritative). Live verification on macOS uses Tart; vetu live verification requires a Linux host.

For source-grounded implementation details, see the [generated code wiki](openwiki/index.md); user and operator walkthroughs are in [wiki/](wiki/README.md).

## UC-01 — Give an agent an isolated development VM

**Host:** macOS + Tart, or Linux + vetu. **Guest:** supported by the selected backend.

```bash
vmcrate init
vmcrate create agent --os macos --mount ~/Dev/myproj:work # on macOS/Tart
# same thing through the convenience alias:
vmcrate new agent --os macos --mount ~/Dev/myproj:work
vmcrate start agent
vmcrate keyinstall agent
vmcrate exec agent uname -m
vmcrate ssh agent
vmcrate stop agent
vmcrate rm agent -f
```

On Linux/vetu choose `--os linux` and omit host mounts (not supported by vetu). The guest sees only configured mounts; `~/.ssh/config` receives a managed host entry when SSH config sync is enabled.

## UC-02 — Share source, read-only docs and a sanitized dependency

```bash
vmcrate mount agent add \
  --path ~/Dev/myproj:work \
  --path ~/Dev/myproj-docs:docs:ro \
  --path ~/Dev/client-lib:lib:sanitize
vmcrate mount agent list
vmcrate stop agent && vmcrate start agent # apply changed mounts
vmcrate sync agent                     # rebuild sanitized copies
vmcrate mount agent remove --alias lib
```

The sanitized tree is a filtered copy, mounted read-only. It does not sync guest edits back. Mounts are revalidated on start. All source folders must be under `allowed_mount_roots` and pass the secret policy.

## UC-03 — Deliver a project token without mounting `.env`

```bash
printf '%s' "$NPM_TOKEN" | vmcrate secret agent set NPM_TOKEN
vmcrate secret agent setf CLIENT_KEY ~/.ssh/id_ed25519_client
vmcrate secret agent list
vmcrate secret agent push --key NPM_TOKEN
vmcrate exec agent 'stat -f %Lp ~/vmcrate-secrets/NPM_TOKEN' # macOS guest
vmcrate secret agent rm NPM_TOKEN
vmcrate secret agent wipe
```

`set` reads stdin; the value is not an argument. Host storage is mode 0600 and guest files are delivered over scp with mode 0600. Lists and audit records do not reveal values.

## UC-04 — Bootstrap a guest repeatably

```bash
vmcrate provision agent --script scripts/01-tools.sh --script scripts/02-project.sh
vmcrate provision agent --script scripts/01-tools.sh --script scripts/02-project.sh # same hashes: skipped
vmcrate provision agent --script scripts/02-project.sh --force --only 1
vmcrate logs agent
```

Steps run in order over SSH. Completion markers include a script hash; changed scripts run again. A failed step stops the sequence and does not receive a success marker.

## UC-05 — Run a multi-VM project

```yaml
# vmcrate-compose.yaml
settings:
  prefix: myproj-
vm:
  - name: mac-builder
    os: macos
    links: [linux-worker]
  - name: linux-worker
    os: linux
    depends_on: [mac-builder]
```

```bash
vmcrate compose config
vmcrate compose pull
vmcrate compose up
vmcrate ps
vmcrate compose exec mac-builder 'sw_vers'
vmcrate compose logs mac-builder
vmcrate compose down
```

A project uses one selected host backend. Tart on macOS supports macOS and Linux guests; vetu on Linux supports Linux guests. Do not assume per-VM host backends in one compose project. Images and optional features must be compatible with the selected backend.

## UC-06 — Resolve guest names and allow peer SSH

Declare `links: [linux-worker]` for the relevant compose service, then:

```bash
vmcrate compose up
vmcrate compose net status
vmcrate compose net sync # after guest IP changes
vmcrate net pair myproj-mac-builder myproj-linux-worker
vmcrate net unpair myproj-mac-builder myproj-linux-worker
```

On Tart, linked sibling guests receive managed `/etc/hosts` entries such as `linux-worker.vmcrate.local`. `net pair A B` lets A SSH to B. The pairing private key stays on the host unless `--push-key` is explicitly used. This does not depend on nested virtualization; nested virtualization availability is a separate host/hypervisor capability. vmcrate does not configure bridge or guest routing for vetu, so managed peer networking is unavailable with vetu's default host-local network.

## UC-07 — Select the guest OS and image

```bash
vmcrate os list
vmcrate create linux-worker --os linux
vmcrate info linux-worker
```

The selected OS determines the per-OS default image. On macOS/Tart both macOS and Linux guests are supported. On Linux/vetu only Linux guests are supported. Windows is reserved and rejected.

## UC-08 — Diagnose a failed start, mount or secret delivery

```bash
vmcrate -v start agent
vmcrate info agent
vmcrate logs agent
tail -50 "$VMCRATE_STATE_DIR/logs/audit.log"
```

Use `-vv` for trace; `RUST_LOG` overrides CLI verbosity. Application logs are under `$STATE_DIR/logs/`; each VM has hypervisor output and a provision log. The audit log records security and lifecycle events without secret values. `start` waits for DHCP IP; password-based SSH operations also wait for port 22 because a guest can receive an IP before sshd is ready.

## UC-09 — Build a reusable VM image

```yaml
# Sandboxfile.yaml
from: ghcr.io/cirruslabs/ubuntu:latest
tag: myproj-base
os: linux
run:
  - scripts/01-tools.sh
  - echo ready > /tmp/myproj-ready
```

```bash
vmcrate build -f Sandboxfile.yaml
vmcrate create worker --image myproj-base --os linux
```

The builder clones the base, starts it, waits for SSH, installs the sandbox key, runs recipe steps and stops the resulting VM. The stopped VM is the reusable image. Remove an existing tag before rebuilding it. Compose can build on demand with `build:`.

## UC-10 — Share a compose file with local `.env` values

```dotenv
# .env (do not commit)
PREFIX=dev-
SRC_DIR=/Users/me/Dev/project
```

```yaml
settings:
  prefix: ${PREFIX:-sandbox-}
vm:
  - name: app
    os: macos
    mounts: ["${SRC_DIR}:work"]
```

```bash
vmcrate compose config
vmcrate compose up
```

Precedence is shell environment → `.env` → default. `${VAR:?message}` fails if a required value is missing. `compose config` prints interpolated values, so do not place secrets in `.env`; use `secret`/`oauth` commands.

## UC-11 — Set VM resources with defaults or per-VM flags

Set global defaults in `~/.config/vmcrate/config.toml`:

```toml
default_cpu = 4
default_memory_mb = 4096
default_disk_gb = 60

[image]
macos = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
linux = "ghcr.io/cirruslabs/ubuntu:latest"
```

Then create a VM with those defaults, or override them for one VM:

```bash
vmcrate create worker --os linux
vmcrate create large-worker --os linux --cpu 8 --memory 8192 --disk 120
```

Built-in resource defaults are 4 vCPUs, 4096 MiB RAM and 60 GB disk. The backend and guest defaults follow the host: Tart/macOS on macOS and vetu/Linux on Linux. `--cpu`, `--memory` (MiB), `--disk` (GB), `--os` and `--image` override configuration for that VM. Compose entries accept per-VM `cpu`, `memory_mb` and `disk_gb` fields.

## UC-12 — Watch what a sandbox is doing (monitoring)

```bash
vmcrate events --since 15m                         # recent guest/egress events
vmcrate events --vm agent --kind egress --json     # one VM's network decisions
vmcrate events --grep denied --since 2h            # free-text search
vmcrate tui                                        # live dashboard: VMs + events
```

`events` reads the structured JSONL stream under `$STATE_DIR/logs/events.jsonl`.
Every egress grant/deny is recorded with its destination and reason, and the
hidden runtime worker records guest command activity. `tui` shows the same data
interactively (`q` quit, `r` refresh, `j`/`k` move, `Enter` filter by VM, `a`
clear). Both commands are read-only and need no operation lock.

## UC-13 — Give a guest a short-lived OAuth access token

```bash
vmcrate oauth agent login github
vmcrate oauth agent list          # PROVIDER SCOPES OBTAINED EXPIRES REFRESH
vmcrate oauth agent push github   # refreshes an expired token first
vmcrate oauth agent logout github # best-effort provider revocation
vmcrate oauth agent wipe github   # remove the delivered guest copy
```

The refresh token and client secret stay on the host; the guest receives only
the access token through the regular secret channel. `list` shows whether a
refresh token is available, and `logout` warns when the provider declares no
revocation endpoint.

**Escape coverage.** `tests/escape.rs` is the dedicated penetration suite:
traversing VM names and shell metacharacters, newline injection into `.conf`,
mount-alias traversal, and guest paths that must never resolve on the host.
Run it with `cargo test --test escape`.

## Live verification record

### 2026-12-11 — two-guest live run (macOS + Linux inside Tart)

Host: Apple M3 Max, macOS 27.0, Tart 2.42.0. Isolated HOME/state under
`~/Dev/vmcrate-live-20261211T183540Z`; every VM was removed afterwards.

- **macOS guest** (`macos-tahoe-base`): 20/20 checks passed — create with
  read-write, read-only and sanitized mounts; start; keyinstall; `uname -m`
  returned `arm64`; the mounted file was readable; read-only and sanitized
  views were visible; secret push produced guest mode `600`; provisioning ran
  and a repeat skipped matching hashes; `info`, `logs`, mount list/sync/remove,
  stop and rm all passed.
- **Linux guest** (`ubuntu` inside Tart): 16/16 after a fix. The first run
  exposed that Tart does not auto-mount its virtio-fs device in Linux guests,
  so `/mnt/shared` stayed empty. `start` now mounts the
  `com.apple.virtio-fs.automount` tag at `/mnt/shared` for Linux guests with
  mounts; the repeat run passed `uname -s`=`Linux`, all three mount kinds,
  secret mode `600`, provisioning, resource overrides, stop and rm.
- **Compose (macOS + Linux project)**: `config` (with `${PREFIX}`/`${SRC_DIR}`
  interpolation), `pull`, `up`, `ps`, `exec`, `logs`, `net status`, `net sync`
  and `down` passed. `net pair` failed on the exact compose names because the
  CLI re-applied the global short-name prefix; `Ctx::normalize_name` now
  prefers an existing exact metadata file, and a repeat pair run on two Linux
  guests passed. `/etc/hosts` entries remain the job of `compose net sync`.
- **Build (UC-09)**: `build -f Sandboxfile.yaml`, `create --image live-base`
  and cleanup passed.
- Not live-verified in this run: an interactive `ssh` session, a real OAuth
  provider browser flow, Docker forwarding (the host daemon was down), and
  vetu on a Linux host.

**2026-12-10, macOS Apple Silicon, Tart 2.42.0.** Real CLI runs used a temporary HOME/state and temporary VM names; created guests and generated image were removed afterwards.

- UC-01: macOS guest create/start/keyinstall/exec/mount/stop/rm passed; `uname -m` returned `arm64`, mounted file was readable.
- UC-02: rw, ro and sanitized mounts were accepted and listed; sanitized copy was built with rsync. Guest-side exclusions were not checked in this run.
- UC-03: secret set via stdin, push over scp and guest permission `600` passed.
- UC-04: live provision ran; a second run skipped the matching marker.
- UC-07: Ubuntu image pulled and Tart Linux guest started; `uname -s` returned `Linux`.
- UC-08: `info` and `logs` commands were exercised; audit assertions also passed in real Tart E2E.
- UC-09: first Ubuntu build exposed a race: DHCP IP was returned before SSH port 22 was ready, so key installation exited 255. This was reproduced. vmcrate now waits up to 180 seconds for port 22 by default; a repeat real Ubuntu `vmcrate build` succeeded and produced a stopped image.
- UC-10: `compose config` validated a Linux guest and project prefix.

The gated real Tart E2E also passed: `VMCRATE_E2E=1 cargo test --test e2e -- --nocapture`. It checked create/start/keyinstall/exec/mount/secret/provision/stop/rm using an isolated HOME.

Not live-verified in that session: full compose-up with two real guests, peer `/etc/hosts` synchronization and `net pair`, OAuth browser authorization, interactive SSH, and vetu on a Linux host. Automated CLI/security tests cover mocked command behavior for these paths but are not live-host evidence.
