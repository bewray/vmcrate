# User cases — vmcrate

Executable end-to-end workflows for the current CLI. Each case lists
prerequisites, exact commands, expected output, a verification step, one error
path, and cleanup. `vmcrate <command> --help` is authoritative for flags.

Version of this document: `0.1.0`.

## Conventions

- **Names.** `vmcrate create dev` creates `sandbox-dev`; the `sandbox-` prefix
  comes from `vm_name_prefix`. Every later command accepts the short name.
  Compose creates exact project names (`myproj-dev`), and top-level commands
  accept those exact names when the `.conf` exists.
- **Guest mount root.** macOS guests see shares under
  `/Volumes/My Shared Files/<alias>`; Linux guests under `/mnt/shared/<alias>`.
  `start` prints the root, and Linux shares are mounted by `start`
  (Tart's `com.apple.virtio-fs.automount` device is not auto-mounted).
- **Shell syntax in `exec`.** Trailing arguments are literal POSIX-quoted argv.
  Use `vmcrate exec dev sh -c 'cmd | cmd'` for pipes, `&&`, `~` expansion or
  redirection.
- **State dir.** The CLI reads `$VMCRATE_STATE_DIR`, defaulting to
  `$HOME/.vmcrate`. `$STATE_DIR` is not an environment variable; use
  `"${VMCRATE_STATE_DIR:-$HOME/.vmcrate}"` in scripts.
- **Isolation.** For repeatable runs use a temporary HOME and state dir, and a
  mount root under `~/Dev` (system zones such as `/tmp` are denied by policy):

  ```bash
  export HOME="$PWD/.live/home"
  export VMCRATE_STATE_DIR="$PWD/.live/state"
  export VMCRATE_ALLOWED_MOUNT_ROOTS="$PWD/.live"
  mkdir -p "$HOME" "$VMCRATE_ALLOWED_MOUNT_ROOTS"
  ```

- **Prerequisites.** macOS: Tart 2.x, Rust toolchain from `rust-toolchain.toml`,
  `ssh`, `scp`, `expect`, `rsync`. Linux: vetu, `/dev/kvm` access, the same
  tools. Tart supports macOS and Linux guests; vetu supports Linux guests only.

## UC-01 — Install, verify and init

**Goal:** a verifiable install and a working backend identity.

**Prerequisites:** repository checkout; Tart (macOS) or vetu (Linux).

**Commands:**

```bash
command -v tart && tart --version          # macOS; expect tart 2.x
scripts/install.sh --user                  # builds with --locked, installs, verifies bytes
hash -r
command -v vmcrate                         # expect ~/.local/bin/vmcrate
vmcrate --version                          # expect vmcrate 0.1.0
cmp -s target/release/vmcrate "$(command -v vmcrate)" && echo "byte-identical"
vmcrate init
vmcrate os list
```

**Expected:** the installer prints `built from commit: <sha>`,
`installed: … (vmcrate 0.1.0)` and `verified: byte-identical copy`.
`init` prints the backend version, the generated
`…/.vmcrate/id_ed25519_sandbox`, the mount whitelist and the next-step hint.

**Verify:** `vmcrate --help | grep -E 'events|tui|new'` lists all three.

**Error path:** `vmcrate create` without a name exits 2 with a clap
`<NAME>` requirement (the name is mandatory).

**Cleanup:** none; keep the state dir for the next cases.

## UC-02 — First sandbox lifecycle

**Goal:** create, boot, key-install, run a command, stop, restart and remove.

**Prerequisites:** UC-01; a fixture directory.

**Setup:**

```bash
mkdir -p ~/Dev/myproj && printf 'hello\n' > ~/Dev/myproj/README.md
```

**Commands:**

```bash
vmcrate create dev --os macos --mount ~/Dev/myproj:work
vmcrate start dev
vmcrate keyinstall dev
vmcrate exec dev uname -m
vmcrate exec dev test -f '/Volumes/My Shared Files/work/README.md' && echo MOUNT_OK
vmcrate ip dev
vmcrate stop dev
vmcrate restart dev
vmcrate ssh dev                 # interactive; Ctrl-D to leave
vmcrate stop dev
vmcrate rm dev -f
```

**Expected:** `create` prints `creating VM 'sandbox-dev'` and the guest path
`/Volumes/My Shared Files/work`; `start` prints `VM 'sandbox-dev' is running,
IP: …` and `guest mount root: /Volumes/My Shared Files`; `keyinstall` ends with
`done. Verify with: vmcrate exec sandbox-dev 'echo ok'`; `uname -m` is `arm64`;
`MOUNT_OK` is printed; `restart` stops and starts again; `rm -f` deletes the VM.

**Error path:** `vmcrate exec dev true` before `keyinstall` exits 255 and now
warns `install the sandbox key first: vmcrate keyinstall sandbox-dev`.

**Cleanup:** `vmcrate rm dev -f`.

**Linux guest variant:** create with `--os linux`; expect `start` to print
`Linux shared folders mounted at /mnt/shared`; check
`vmcrate exec dev test -f /mnt/shared/work/README.md`.

## UC-03 — Mounts: read-write, read-only, sanitized

**Goal:** share a project read-write, docs read-only, and a filtered copy.

**Prerequisites:** UC-02 setup; `rsync` for sanitized mounts.

**Setup:**

```bash
mkdir -p ~/Dev/myproj ~/Dev/docs ~/Dev/client-lib
printf 'hello\n' > ~/Dev/myproj/README.md
printf 'docs\n' > ~/Dev/docs/guide.md
printf 'lib\n' > ~/Dev/client-lib/lib.txt
printf 'SECRET=do-not-share\n' > ~/Dev/client-lib/.env
```

**Commands:**

```bash
vmcrate mount dev add \
  --path ~/Dev/myproj:work \
  --path ~/Dev/docs:docs:ro \
  --path ~/Dev/client-lib:lib:sanitize
vmcrate mount dev list
vmcrate stop dev && vmcrate start dev
vmcrate sync dev
vmcrate exec dev sh -c 'cat "/Volumes/My Shared Files/work/README.md"'
vmcrate exec dev sh -c 'test -f "/Volumes/My Shared Files/lib/.env" || echo SANITIZED'
vmcrate mount dev remove --alias lib
```

**Expected:** `mount add` prints the guest path for each alias;
`mount list` shows `HOST -> MOUNT NAME [FLAGS]` and the guest root; the mounted
file is readable; the sanitized tree has no `.env`; `sync` rebuilds the copy;
`mount remove` succeeds.

**Error path:** `vmcrate mount dev add --path /etc:bad` exits 1 with
`forbidden by the security policy`.

**Cleanup:** `vmcrate rm dev -f`.

## UC-04 — Secrets without mounting `.env`

**Goal:** deliver a token and a key file into the guest with mode `600`.

**Prerequisites:** a running VM with the key installed.

**Commands:**

```bash
printf '%s' "$NPM_TOKEN" | vmcrate secret dev set NPM_TOKEN
vmcrate secret dev setf CLIENT_KEY ~/.ssh/id_ed25519_client
vmcrate secret dev list
vmcrate secret dev push --key NPM_TOKEN
vmcrate exec dev sh -c 'stat -f %Lp ~/vmcrate-secrets/NPM_TOKEN'   # macOS
vmcrate exec dev sh -c 'stat -c %a ~/vmcrate-secrets/NPM_TOKEN'    # Linux
vmcrate secret dev rm NPM_TOKEN
vmcrate secret dev wipe
```

**Expected:** `list` shows names and sizes only; `push` delivers over scp;
the guest mode is `600`; `rm`/`wipe` remove the host and guest copies.

**Error path:** `vmcrate secret dev push` on a stopped VM fails with a clear
message and leaves the host copy intact.

**Cleanup:** `vmcrate secret dev rm NPM_TOKEN; vmcrate secret dev wipe; vmcrate rm dev -f`.

## UC-05 — Repeatable provisioning

**Goal:** run ordered bootstrap scripts once, skip unchanged steps, re-run on
demand.

**Prerequisites:** a running VM; two scripts.

**Setup:**

```bash
printf 'echo step-one\n' > ~/01.sh
printf 'echo step-two\n' > ~/02.sh
```

**Commands:**

```bash
vmcrate provision dev --script ~/01.sh --script ~/02.sh
vmcrate provision dev --script ~/01.sh --script ~/02.sh   # skipped
vmcrate provision dev --script ~/02.sh --force --only 2   # re-run step 2
```

**Expected:** the first run reports `2 step(s) executed`; the second reports
`already done — skipped` for both; `--force --only 2` runs step 2 only.

**Error path:** a script that exits non-zero stops the sequence and receives no
success marker; the next run retries it.

**Cleanup:** remove `~/.vmcrate/provisioned/dev` or `vmcrate rm dev -f`.

## UC-06 — Resources and defaults

**Goal:** per-VM CPU/RAM/disk overrides.

**Commands:**

```bash
vmcrate create large --os linux --cpu 2 --memory 2048 --disk 20
vmcrate info large
vmcrate rm large -f
```

**Expected:** `info` shows `cpu/mem: 2 / 2048MB` and `disk: 20GB`.

**Error path:** `vmcrate create bad --cpu 0` exits 1 with a positive-integer
error.

**Cleanup:** `vmcrate rm large -f`.

## UC-07 — Compose project

**Goal:** operate a multi-VM project with exact project names.

**Setup (`vmcrate-compose.yaml`):**

```yaml
settings:
  prefix: myproj-
vm:
  - name: builder
    os: macos
    links: [worker]
  - name: worker
    os: linux
    depends_on: [builder]
```

**Commands:**

```bash
vmcrate compose config
vmcrate compose pull
vmcrate compose up
vmcrate ps
vmcrate compose exec builder sh -c 'sw_vers -productVersion'
vmcrate compose logs builder
vmcrate compose down
```

**Expected:** `compose config` prints the exact names `myproj-builder` and
`myproj-worker`; `up` starts them in dependency order; `ps` lists both;
`compose exec/logs` take **service** names (`builder`); `down` deletes both.

**Error path:** `vmcrate start myproj-builder` works with the exact name;
`vmcrate start builder` is a different (short) name and fails with a create
hint.

**Cleanup:** `vmcrate compose down`.

## UC-08 — Compose networking

**Goal:** linked guests resolve each other and can pair SSH trust.

**Prerequisites:** UC-07 with `links: [worker]`; both guests running.

**Commands:**

```bash
vmcrate compose up
vmcrate compose net status
vmcrate compose net sync
vmcrate exec myproj-builder sh -c 'grep -i worker /etc/hosts'
vmcrate net pair myproj-builder myproj-worker
vmcrate net unpair myproj-builder myproj-worker
vmcrate compose down
```

**Expected:** `compose net sync` writes managed `/etc/hosts` entries such as
`worker.vmcrate.local`; `net pair` authorizes a dedicated key on the peer.

**Error path:** `vmcrate net pair` on a stopped VM fails with
`is not running — pair after compose up`.

**Cleanup:** `vmcrate compose down`.

## UC-09 — Build a reusable image

**Goal:** build a stopped image from a Sandboxfile and clone it.

**Setup (`Sandboxfile.yaml`):**

```yaml
from: ghcr.io/cirruslabs/ubuntu:latest
tag: myproj-base
os: linux
run:
  - echo ready > /tmp/myproj-ready
```

**Commands:**

```bash
vmcrate build -f Sandboxfile.yaml
vmcrate create worker --image myproj-base --os linux
vmcrate rm worker -f
vmcrate rm myproj-base -f
```

**Expected:** the build starts the base, installs the key, runs the steps and
stops the VM; the tag is reusable; rebuilding an existing tag fails clearly.

**Error path:** `vmcrate build -f Sandboxfile.yaml` twice without removing the
tag exits 1 with a tag-collision message.

**Cleanup:** `vmcrate rm myproj-base -f`.

## UC-10 — Compose `.env` interpolation

**Goal:** share composition values without committing them.

**Setup (`.env` next to the compose file):**

```dotenv
PREFIX=dev-
SRC_DIR=/Users/me/Dev/project
```

and `prefix: ${PREFIX:-sandbox-}` in the compose file.

**Commands:**

```bash
vmcrate compose config
```

**Expected:** the effective prefix is `dev-`; shell environment wins over
`.env`, which wins over the default.

**Error path:** `${REQUIRED:?set REQUIRED}` with no value exits 1 with the
custom message.

**Cleanup:** delete `.env` from any shared checkout (never commit it).

## UC-11 — Monitoring: events and the TUI

**Goal:** inspect guest/egress activity and watch VMs live.

**Prerequisites:** at least one egress decision (an agent run or a policy
grant/deny) has been recorded, or a synthetic `events.jsonl`.

**Commands:**

```bash
vmcrate events
vmcrate events --kind egress --since 15m
vmcrate events --grep denied --json
vmcrate events --limit 20
vmcrate tui
vmcrate tui --refresh 10 --vm dev
```

**Expected:** `events` prints `timestamp kind subject`; `--json` prints the raw
JSONL; `--since` accepts `30s/15m/2h/1d`; `tui` shows VMs on the left and events
on the right (`q` quit, `r` refresh, `j`/`k` move, `Enter` opens the selected
VM's run log, `a` returns to events). `--refresh` sets the 1-60 s interval,
`--vm` starts on that VM's log, and `--no-color` replaces the reverse-video
highlight with a `>` marker.

**Scope note:** the stream currently contains **egress** decisions
(`kind=egress`, `subject=host:port`). There is no per-guest command event yet, so
`--vm` matches the free-text `subject` (e.g. a hostname), not a VM name. No
events file prints `no events recorded yet` to stderr.

**Error path:** `vmcrate events --since 15` exits 1 with
`--since expects a duration like 30s, 15m, 2h or 1d`.

**Cleanup:** none (read-only).

## UC-12 — OAuth access token for a guest

**Goal:** authorize on the host and deliver only a short-lived access token.

**Prerequisites:** a provider app registered with a loopback callback
(`http://127.0.0.1/callback`; GitHub accepts any loopback port), and this block
in `~/.config/vmcrate/config.toml` (scopes are a **space/comma string**, not a
TOML array):

```toml
[oauth_github]
client_id = "Iv1…"
client_secret = "…"
scopes = "repo read:user"
```

**Commands:**

```bash
vmcrate oauth dev login github
vmcrate oauth dev list          # PROVIDER SCOPES OBTAINED EXPIRES REFRESH
vmcrate oauth dev push github   # refreshes an expired access token first
vmcrate oauth dev logout github # best-effort RFC 7009 revocation
vmcrate oauth dev wipe github
```

**Expected:** `list` shows the provider, scopes, obtained/expiry and `REFRESH`
(`yes`/`no`); `push` writes `OAUTH_GITHUB_TOKEN` mode `600`; the refresh token
never leaves the host; `logout` warns when the provider has no revocation
endpoint (GitHub).

**Error path:** `vmcrate oauth dev login github` without configuration exits 1
with the exact `[oauth_github] client_id = "…"` hint.

**Cleanup:** `vmcrate oauth dev logout github; vmcrate oauth dev wipe github`.

## UC-13 — Diagnostics and error paths

**Goal:** diagnose a VM and recognise the common failure modes.

**Commands:**

```bash
vmcrate doctor --name dev
vmcrate info dev
vmcrate logs dev
vmcrate ps
vmcrate exec dev true          # before keyinstall
vmcrate events --since 15      # invalid duration
```

**Expected:** `doctor` prints bounded backend/journal checks; `info` prints
`state: missing (run: vmcrate doctor --name …)` when the backend entry is gone;
`ps` prints `missing` instead of a blank state; `exec` before `keyinstall` warns
and exits 255; the invalid `--since` exits 1.

**Error path:** `vmcrate logs missing` exits 1 with the log-path hint.

**Cleanup:** none.

## UC-14 — Copy files in and out

**Goal:** move a file between host and guest without SSH quoting.

**Commands:**

```bash
printf 'from-host\n' > ~/in.txt
vmcrate cp ~/in.txt dev:/tmp/in.txt
vmcrate exec dev sh -c 'cat /tmp/in.txt'
vmcrate cp dev:/tmp/in.txt ~/out.txt
cat ~/out.txt
```

**Expected:** both copies succeed and the content round-trips.

**Error path:** `vmcrate cp dev:/../../etc/passwd ~/x` fails because the guest
path is not resolved on the host.

**Cleanup:** `rm ~/in.txt ~/out.txt; vmcrate rm dev -f`.

## Live verification records

### 2026-12-11 — two-guest live run (macOS + Linux inside Tart)

Host: Apple M3 Max, macOS 27.0, Tart 2.42.0. Isolated HOME/state under
`~/Dev/vmcrate-live-20261211T183540Z`; every VM was removed afterwards.

- **macOS guest** (`macos-tahoe-base`): 20/20 checks passed — create with
  read-write, read-only and sanitized mounts; start; keyinstall; `uname -m`
  returned `arm64`; mounted file readable; read-only and sanitized views
  visible; secret push produced guest mode `600`; provisioning ran and a repeat
  skipped matching hashes; `info`, `logs`, mount list/sync/remove, stop and rm
  passed.
- **Linux guest** (`ubuntu` inside Tart): 16/16 after a fix. The first run
  exposed that Tart does not auto-mount its virtio-fs device in Linux guests, so
  `/mnt/shared` stayed empty. `start` now mounts
  `com.apple.virtio-fs.automount` at `/mnt/shared` for Linux guests with mounts;
  the repeat run passed `uname -s`=`Linux`, all three mount kinds, secret mode
  `600`, provisioning, resource overrides, stop and rm.
- **Compose (macOS + Linux)**: `config` with `${PREFIX}`/`${SRC_DIR}`,
  `pull`, `up`, `ps`, `exec`, `logs`, `net status`, `net sync`, `down` passed.
  `net pair` failed on the exact compose names because the CLI re-applied the
  global prefix; `Ctx::normalize_name` now prefers an existing exact metadata
  file, and a repeat pair run passed. `/etc/hosts` remains the job of
  `compose net sync`.
- **Build (UC-09)**: `build -f Sandboxfile.yaml`, `create --image live-base` and
  cleanup passed.
- Not live-verified in this run: an interactive `ssh` session, a real OAuth
  provider browser flow, Docker forwarding (the host daemon was down), and vetu
  on a Linux host.

### 2026-12-10 — first live macOS/Tart run

Real CLI runs used a temporary HOME/state and temporary VM names; created
guests and the generated image were removed afterwards.

- UC-01: macOS guest create/start/keyinstall/exec/mount/stop/rm passed;
  `uname -m` returned `arm64`; mounted file readable.
- UC-02: rw, ro and sanitized mounts accepted and listed; the sanitized copy
  was built with rsync; guest-side exclusions were not checked in this run.
- UC-03: secret set via stdin, push over scp and guest mode `600` passed.
- UC-04: live provision ran; a second run skipped the matching marker.
- UC-07: Ubuntu image pulled and the Tart Linux guest started; `uname -s`
  returned `Linux`.
- UC-08: `info` and `logs` exercised; audit assertions also passed in the real
  Tart E2E.
- UC-09: the first Ubuntu build exposed a DHCP-before-SSH race (exit 255);
  vmcrate now waits up to 180 s for port 22, and the repeat build succeeded.
- UC-10: `compose config` validated a Linux guest and project prefix.

## Known limits

- OAuth browser flows require a provider app with a loopback callback; providers
  that demand an exact callback port are not supported by the ephemeral-port
  flow.
- The broker's live end-to-end grant/revocation proof is not covered here; the
  host-side policy tests and the live default-deny proof are separate.
- Docker forwarding requires a Linux guest and a running host Docker daemon.
- vetu live verification requires a Linux host; it is not exercised by the
  macOS live run.
