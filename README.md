# vmcrate

**vmcrate** — a manager of Tart-based VM sandboxes for safe AI-agent work on
your code. Flat state files under `~/.vmcrate`, a predictable CLI and
fail-closed security by default.

> Русская версия: [README.ru.md](README.ru.md)

Highlights:

* Sandboxes on Virtualization.framework (macOS) and, via the `vetu` backend,
  Cloud Hypervisor (Linux): the guest is isolated from the host — the agent
  only sees what is explicitly mounted.
* Fail-closed security: a mount-root whitelist, system zones always denied, a
  secret scanner, sanitized copies; every decision lands in the audit log.
* Leak-free secrets: 0600 host storage, scp delivery, values travel through
  stdin only — never argv, never logs.
* Multi-VM projects: `vmcrate-compose.yaml` with `depends_on`, profiles and
  per-OS images; `.env` values interpolate as `${VAR}`.
* Custom VM images: `Sandboxfile.yaml` — a Dockerfile-style recipe producing
  a reusable local image.
* Guest-to-guest wiring: managed `/etc/hosts` blocks and `net pair` for
  mac↔linux ssh trust without nested virtualization.
* Multilingual output: `locale = "en" | "ru"` (Symfony-style catalogs with
  `%placeholders%`); defaults from `LANG`.

## Quick start

macOS 13+ on Apple Silicon, [Tart 2.x](https://tart.run)
(`brew install openai/tools/tart`), `expect`/`ssh` (bundled with macOS).

Platforms:

| Host | Status |
|---|---|
| macOS 13+ (Apple Silicon) | supported today |
| Linux | supported — `BACKEND=vetu` ([openai/vetu](https://github.com/openai/vetu); Linux guests only, no host mounts yet) |
| Windows | todo — reserved `qemu` backend (see ROADMAP §8) |

Guests: macOS and Linux today, Windows guest is reserved (`os list`).

```bash
cd Infra/vmcrate
scripts/install.sh --user    # build + install to ~/.local/bin — callable from
                             # anywhere; re-run to pick up a new version
                             # (system-wide: sudo scripts/install.sh)
vmcrate init                                 # verify tart + generate the sandbox SSH key
vmcrate create dev --mount ~/Dev/myproject   # clone the base image + mount
vmcrate start dev                               # start in the background + wait for an IP
vmcrate keyinstall dev                       # install the key into the guest (once)
vmcrate exec dev 'uname -m'                  # run a command without logging in
vmcrate stop dev && vmcrate rm dev -f   # clean up
```

A multi-VM project is two compose commands plus the global `ps`:

```bash
vmcrate compose up      # depends_on ordering, parallel IP waits
vmcrate compose down    # stop and remove everything, clean the ssh config
```

`vmcrate ps` lists every sandbox (docker ps) — the project VMs are right
there too.

## Usage

| Command | What it does |
|---|---|
| `create <name> [--os macos\|linux] [--image] [--cpu/--memory/--disk] [--rosetta] [--mount PATH[:ALIAS][:ro][:sanitize]]` | clone the base image into a new VM |
| `start <name> [--gui]` · `restart [--gui/--headless]` | start · restart (docker restart; the flags switch the display mode) |
| `ssh <name>` · `exec <name> <cmd…>` | interactive login · run a command without one |
| `keyinstall <name>` | install the SSH key into the guest (once, after create+start) |
| `ip <name>` · `ps` · `logs <name>` · `info <name>` | guest IP · all sandboxes · log tail · one VM.s facts · pre-pull an image |
| `cp <vm>:<path> <path>` · `cp <path> <vm>:<path>` | copy files host↔guest (docker cp syntax) |
| `stop <name>` · `restart <name>` · `rm <name> [-f]` | stop · restart (docker restart) · remove the VM with its metadata |
| `mount <name> add\|list\|remove` | mounts: several paths via repeatable `--path`, `remove --alias` |
| `sync <name>` | rebuild the sanitized mount copies |
| `secret <name> set\|setf\|list\|rm\|push\|wipe` | secrets: host storage + delivery into the guest |
| `provision <name> --script … [--force] [--only]` | idempotent bootstrap (sha256 markers) |
| `os list` | the guest OS catalog and per-OS default images |
| `init` | verify the backend binary and generate the sandbox SSH key |
| `compose [-f file] config\|pull\|up\|stop\|restart\|down\|exec\|logs\|net` | project orchestration |
| `build [-f Sandboxfile.yaml] [--tag] [--env-file]` | build a reusable VM image |
| `net pair\|unpair <a> <b>` | guest→guest ssh trust |
| `-v/-q`, `RUST_LOG` | log levels; log files live in `$STATE_DIR/logs/` |

## Security (fail closed)

* Only explicitly added mounts, and only from the `allowed_mount_roots`
  whitelist (default `~/Dev`); every mount is re-checked on each `up`.
* System zones (`$HOME`, `/`, `/Users`, `/System`, `/Library`, `/private`,
  `/etc`, `/usr`, `/bin`, `/sbin`, `/var`, `/opt`) are always denied —
  `--force` does not help. Paths are canonicalized: `..`-traversal and
  symlink escapes do not get through.
* VM names, mount aliases and SSH_USER pass a character whitelist at the
  boundary — host path traversal and guest shell injection are impossible;
  SSH_PASSWORD travels to expect via the environment, never the script.
* Secrets inside mounts (`.ssh`, `.env`, `*.pem`, `id_rsa*`, …): the
  `secret_policy = "deny"|"warn"` policy; the knowing bypass is
  `mount add --force` (a loud warning + an audit record). `.env.example` is
  not a secret, `.git`/`node_modules` are not scanned, depth is
  `secret_scan_depth`.
* **Sanitized mounts** (`--sanitize`) never hand the guest the original: an
  rsync copy without secrets (full tree walk, no depth limit) is built under
  `~/.vmcrate/sync/<name>/<alias>/`; it is read-only in the guest.
* The secret storage (`$STATE_DIR/secrets/`) is never mountable — not even as
  a subdirectory, not even with `--force`.
* Every security decision is a flat line in `$STATE_DIR/logs/audit.log`:
  `mount_allowed`, `mount_denied`, `secret_pushed`, `provision_step_done`, …

A dedicated regression suite for sandbox escapes: `cargo test --test security`.

## Projects

### compose — multi-VM from one file (`vmcrate-compose.yaml`)

```yaml
settings:
  prefix: myproj-             # VM names: myproj-<name>

vm:
  - name: mac-builder
    os: macos                 # macos | linux | windows (reserved)
    cpu: 8
    mounts: ["../project:work:sanitize", "../docs:docs:ro"]
    secrets: [NPM_TOKEN]      # delivered into the guest after up
    provision: [bootstrap/01-tools.sh]
    links: [linux-runner]     # /etc/hosts peer records in both guests
    auto_provision: true
  - name: linux-runner
    os: linux
    depends_on: [mac-builder]
    profiles: [full]
```

`depends_on` defines the start order (topological levels); IP waits inside a
level run in parallel; `profiles` are enabled with `--profile`; after `up`,
`links` syncs the managed `/etc/hosts` block inside every linked guest
(`<name>.vmcrate.local` → IP) — a working mac↔linux setup without nested
virtualization; `compose net status|sync` shows the state and re-syncs after a
DHCP change. `vmcrate net pair a b` grants guest `a` ssh access to `b` (the
keypair lives on the host; `--push-key` copies the private half into a guest —
a knowing, warned-about risk).

### Sandboxfile — your own VM image (Dockerfile-style)

```yaml
from: ghcr.io/cirruslabs/ubuntu:latest   # the base image
tag: myproj-base                         # the built image name
os: linux                                # optional
run:                                     # steps in order, like RUN
  - scripts/01-apt.sh                    # a script file (relative to the recipe)
  - apt-get install -y curl              # an inline command
```

`vmcrate build` clones the base, applies the steps over ssh and stops the VM —
the stopped VM is the image (`tart list` sees it). In a compose project it is attached
with `build: Sandboxfile.yaml` and built lazily on the first `up`; specifying
`image` and `build` together is an error. Rebuilding over an existing tag is
refused (`rm` first).

### .env — values for `${VAR}` in the YAML

A `.env` file sits next to the compose file or the recipe (docker-compose
format: `KEY=value`, `#` comments, `export`, quotes):

```yaml
settings:
  prefix: ${PREFIX:-sandbox-}
vm:
  - name: ${SVC}
    image: ${IMAGE:?set IMAGE in .env}
    mounts: ["${DIR}/src:work"]
```

* Operators: `${VAR}`, `${VAR:-default}` (unset and empty), `${VAR-default}`
  (unset only), `${VAR:?text}` — an error when the variable is missing;
  `$$` is a literal `$`.
* Precedence: shell variable > `.env` > default; `--env-file PATH` points at
  an explicit file (must exist).
* Scope — host-side fields only; `$` inside guest `run:` steps is expanded by
  the guest shell.
* `.env` is not for secrets: an interpolated value is visible in
  `compose config`; tokens go through `vmcrate secret`, and `.env` files inside
  mounted directories are banned by the SecretScanner anyway.

## Configuration

Precedence: env (`VMCRATE_*`) → `~/.config/vmcrate/config.toml` → defaults.
Every key is addressable as `VMCRATE_<KEY>` (e.g. `VMCRATE_TART_BIN`,
`VMCRATE_STATE_DIR`, `VMCRATE_LOCALE`).

```toml
locale = "en"                   # interface language: en | ru (default from $LANG)
backend = "tart"                # the hypervisor: "tart" (macOS) or "vetu" (Linux);
                                # avf/qemu stay reserved (fail-closed)
vetu_bin = "vetu"               # only meaningful with BACKEND=vetu
tart_bin = "tart"
vm_name_prefix = "sandbox-"
default_os = "macos"           # macos | linux
default_cpu = 4
default_memory_mb = 4096
default_disk_gb = 60            # grow-only (a tart limitation)
allowed_mount_roots = ["/Users/you/Dev"]
ip_wait_seconds = 180
secret_policy = "deny"          # deny | warn
secret_scan_depth = 4
ssh_config_sync = true          # the managed block in ~/.ssh/config
state_dir = "/Users/you/.vmcrate"

[image]                         # per-OS default images (create/compose)
macos = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
linux = "ghcr.io/cirruslabs/ubuntu:latest"
```

Interface language: `locale = "en" | "ru"` (or the `VMCRATE_LOCALE`
variable); when unset it is derived from `LANG` (`ru*` → Russian). An
unsupported locale is a configuration error (fail closed). Messages follow
the Symfony style: catalogs with dotted keys and `%placeholders%`
(`src/i18n.rs`).

## Observability

User-plane: the `[vmcrate] …` prefix, in the configured locale. Operator
plane: `tracing` on stderr (WARN by default; `-v` → DEBUG, `-vv` → TRACE,
`-q` → errors only, `RUST_LOG` beats the flags) and the full DEBUG stream in
`$STATE_DIR/logs/vmcrate.YYYY-MM-DD.log` (daily rotation, 14-day retention).
Security decisions are duplicated into `$STATE_DIR/logs/audit.log`.

## State files

```text
~/.vmcrate/
├── <name>.conf                  # KEY=value (BASE_IMAGE, OS, SSH_*, CPU, DISK_GB, ROSETTA, IP, …)
├── <name>.mounts                # host<TAB>alias[<TAB>flags] (ro, force, sanitize)
├── <name>.pid                   # pid of the tart run process
├── secrets/<name>/<KEY>         # secret values (0o600)
├── provisioned/<name>/          # provision step markers (sha256)
├── logs/                        # tart run, vmcrate.YYYY-MM-DD.log, audit.log
├── sync/<name>/<alias>/         # sanitized mount copies (secret-free)
└── id_ed25519_sandbox(.pub)     # the SSH key of every sandbox
```

The `# BEGIN/END vmcrate-managed` block in `~/.ssh/config` provides a
`Host <name>` entry (IP, User, IdentityFile) after every successful `start` and
is removed on `rm`; everything outside the block is untouched. Disable
with `ssh_config_sync = false`.

## Docs

* [**ARCHITECTURE.md**](ARCHITECTURE.md) — layers, module map, platform seam
* [**ROADMAP.md**](ROADMAP.md) — plan, decisions and status
* [**USER_CASES.md**](USER_CASES.md) — scenarios UC-01…UC-10

## Development

```bash
cargo test                       # 117 unit + 70 cli + 16 security (fake tart/vetu/rsync/ssh/expect/scp shims)
cargo test --test security       # the security suite only: sandbox escapes and injections
VMCRATE_E2E=1 cargo test --test e2e   # a full cycle against the real Tart (outside CI)
cargo llvm-cov --summary-only    # line coverage ≥85%
cargo clippy --all-targets -- -D warnings && cargo fmt --check
cargo mutants -f 'src/security.rs' -f 'src/ssh.rs'   # mutation-check the security code
scripts/install.sh --user         # reinstall the binary after code changes
```

The harness is shared (`tests/common`): `tart`/`rsync`/`ssh`/`expect`/`scp`
shims and an isolated `HOME` per test; tests clean up after themselves even
on panic. All OS-specific code lives in `src/platform.rs`, the single seam
for future backends (the windows guest is reserved and rejected with a clear
message).
