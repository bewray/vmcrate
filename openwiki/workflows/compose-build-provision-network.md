---
type: workflow guide
title: Compose, Image Builds, Provisioning, and VM Networking
description: Explains how vmcrate parses and interpolates multi-VM projects, plans profiles and dependencies, builds reusable Sandboxfile images, provisions idempotently, and wires guest-to-guest names and SSH trust.
tags: [compose, image builds, provisioning, networking, sandboxfile]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-e68df987eba5f2df3cb5c774
    resource: repo://src/buildfile.rs
  - id: openwiki-source-42616554225a779b715f3c86
    resource: repo://src/commands/build.rs
  - id: openwiki-source-f353eff494f06c70e550fca3
    resource: repo://src/commands/compose.rs
  - id: openwiki-source-8235ec9c5b9faf0823cb9401
    resource: repo://src/commands/net.rs
  - id: openwiki-source-69bbfbd0ddb4b95982624a14
    resource: repo://src/compose.rs
  - id: openwiki-source-50ee81d89346e2a6fc06dbc3
    resource: repo://src/envfile.rs
  - id: openwiki-source-413f985bf19f6cd8996a101a
    resource: repo://src/net.rs
  - id: openwiki-source-c4b324c28d245fea0721db10
    resource: repo://src/provision.rs
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# Compose, Image Builds, Provisioning, and VM Networking

`vmcrate compose` is a project-level planner, not a second VM lifecycle. It parses a declarative YAML project, computes a safe order, and reuses the single-VM `create`, `start`, key-installation, secret, provisioning, lifecycle, and remote-execution primitives. This keeps image creation, state, and backend behavior consistent with ordinary VM commands. For the underlying VM state model, see [VM State and Persistence](../architecture/vm-state-and-persistence.md).

## Project file and interpolation

The default project file is `vmcrate-compose.yaml` (then `vmcrate-compose.yml`), or pass `-f PATH`. A project can set a name prefix and declare `vm` entries:

```yaml
settings:
  prefix: demo-
vm:
  - name: app
    os: macos
    cpu: 4
    memory_mb: 4096
    mounts: ["../app:work:sanitize"]
    links: [worker]
    provision: [scripts/app.sh]
    auto_provision: true
  - name: worker
    os: linux
    depends_on: [app]
    profiles: [full]
    build: Sandboxfile.yaml
```

Supported per-VM settings include `os`, `image` or `build`, `cpu`, `memory_mb`, `disk_gb`, `rosetta`, `mounts`, `secrets`, `provision`, `links`, `depends_on`, `profiles`, and `auto_provision`. Names are checked with the same VM-name security rules used by the CLI. Names must be unique; `depends_on` and `links` must reference declared VMs; an `image` and `build` cannot be specified together. Relative mounts and provisioning paths resolve from the compose file directory, not the caller's current directory. Mount syntax remains `PATH[:ALIAS][:ro][:sanitize]`.

All host-side scalar fields and list items are interpolated before validation. The default `.env` is optional and lives beside the YAML; `--env-file PATH` selects an explicit file, whose absence is an error. **The host shell takes precedence over `.env`**, and `${VAR:-default}`, `${VAR-default}`, `${VAR:?message}`, and `${VAR?message}` are supported. An unset ordinary variable becomes empty with a warning. `$$` escapes a dollar sign. `compose config` prints effective values, so treat its output as public. Interpolation is deliberately not applied to Sandboxfile `run` steps: `$HOME` and other shell expressions must survive to execute inside the guest.

## Selection, profiles, and dependency execution

Without `--vm`, all VMs are candidates. `--vm NAME` selects that VM plus its transitive `depends_on` dependencies. A VM with no profiles is always eligible; a profiled VM is included only when one of its profiles is requested. The resulting set is divided with Kahn topological sorting into levels. A dependency cycle is an error, and an unknown reference is rejected during loading.

```mermaid
flowchart TD
    A["load YAML and .env"] --> B["interpolate host fields"]
    B --> C["validate names OS and references"]
    C --> D["select --vm dependencies"]
    D --> E["filter --profile"]
    E --> F["topological levels"]
    F --> G["create each VM in level"]
    G --> H["start level in parallel"]
    H --> I["key install secrets and optional provision"]
    I --> J["sync linked guest hosts blocks"]
    F --> K["cycle error"]
```

This flow shows compose planning and execution; the create/start/provision operations remain the single-VM primitives.

For each level, missing VMs are created sequentially because cloning is heavy I/O and the backend does not provide locking. The VMs in that level then start in parallel, each waiting for its own address. Only after a level is started are its key installation, secret pushes, and optional provisioning performed; the next dependency level waits for this work to finish. By default a failure aborts the project. `--keep-going` records failed VMs and continues independent work, returning exit code 1 at the end. `--no-provision` suppresses compose provisioning.

Useful operations are:

```bash
vmcrate compose -f vmcrate-compose.yaml config
vmcrate compose -f vmcrate-compose.yaml pull
vmcrate compose -f vmcrate-compose.yaml up --profile full
vmcrate compose -f vmcrate-compose.yaml up --vm worker
vmcrate compose -f vmcrate-compose.yaml exec app uname -a
vmcrate compose -f vmcrate-compose.yaml logs app
vmcrate compose -f vmcrate-compose.yaml stop
vmcrate compose -f vmcrate-compose.yaml restart
vmcrate compose -f vmcrate-compose.yaml down
```

`down` reuses lifecycle removal and deletes the project's VMs and associated metadata rather than merely editing the YAML. Backend capabilities still matter; see [Hypervisor Backends](../integrations/hypervisor-backends.md).

## Sandboxfile image builds

A `Sandboxfile.yaml` describes a reusable stopped VM image:

```yaml
from: ghcr.io/cirruslabs/ubuntu:latest
tag: project-base
os: linux
run:
  - scripts/install-tools.sh
  - echo ready > /etc/project-image
```

`from`, `tag`, and `os` are host-side interpolated fields. Each `run` item is either an existing script path relative to the recipe or an inline guest-shell command. The standalone command is:

```bash
vmcrate build -f Sandboxfile.yaml
```

The builder validates the tag, clones the base through the ordinary create path, boots the VM, installs the SSH key, executes the ordered steps through provisioning, and stops it. The tag is a local VM name because tart has no separate image store; remove that VM before rebuilding the same tag. Compose `build: PATH` loads the recipe relative to the compose file and builds it on demand only when the recipe tag does not already exist. A compose-built VM therefore clones the resulting stopped local VM just like any other image.

## Idempotent provisioning

Provision scripts are executed over `ssh ... /bin/sh -s` in declaration order. The host computes each script's SHA-256 and stores a marker at `$STATE_DIR/provisioned/<vm>/<NN>-<slug>.done`; the marker records the hash and completion time. A matching slug and hash is skipped on later runs, while changed content runs again. `--force` reruns it. A failed step writes no marker, stops the run (fail fast), and appends stdout and stderr to `logs/<vm>.provision.log`.

Scripts receive `VMCRATE_VM_NAME`, `VMCRATE_VM_IP`, and `VMCRATE_SECRETS_DIR`. Secret values are not put in the shell preamble or process arguments; scripts read secret files in the guest. The SSH key must already work, and the VM must be running with an address.

```mermaid
sequenceDiagram
    participant C as compose or provision
    participant P as provisioning engine
    participant S as state markers
    participant G as guest shell over SSH
    C->>P: ordered script paths
    P->>P: hash and derive slug
    P->>S: find matching hash marker
    alt marker matches and no force
        S-->>P: already done
        P-->>C: skip step
    else step needs execution
        P->>G: script plus non-secret environment
        G-->>P: exit status and output
        P->>S: write marker only on success
        P-->>C: count executed or fail
    end
```

The diagram shows why markers are a completion record rather than a request record: a failed step remains eligible for retry.

Compose runs declared `provision` paths only when `auto_provision: true`; otherwise it tells the operator to run `vmcrate provision NAME`. `vmcrate provision` also supports selecting a script by slug or 1-based index and forcing execution. Secret and OAuth handling is documented in [Secrets and OAuth](../security/secrets-and-oauth.md).

## Guest-to-guest links and trust pairing

A `links` declaration creates a bidirectional relationship even when only one VM lists the other. After `up`, compose reads peer IPs from VM state and synchronizes a managed block in each linked guest's `/etc/hosts`. Entries have both full and short aliases, such as `demo-worker.vmcrate.local` and `worker.vmcrate.local`. Only IPs and names are written; the original file is updated in place so its owner and permissions survive. A peer that is down contributes no line, and a down guest is skipped; run sync again after DHCP or startup changes:

```bash
vmcrate compose -f vmcrate-compose.yaml net status
vmcrate compose -f vmcrate-compose.yaml net sync
```

The network connects sibling VMs over the hypervisor's shared NAT; nested virtualization is a separate capability that depends on the host and hypervisor. `net status` reports VM, IP, peers, and whether the managed hosts block is synced, stale, unreadable, or down.

Name resolution does not grant SSH trust. Pairing is explicit:

```bash
vmcrate net pair demo-app demo-worker
vmcrate net pair demo-app demo-worker --push-key
vmcrate net unpair demo-app demo-worker
```

Pairing generates or reuses an Ed25519 keypair on the host, authorizes its public key on the destination VM, and tags the authorization for later removal. `--push-key` additionally copies the private half into the source VM and is an explicit security tradeoff; otherwise the private key stays on the host. Both VMs must be running. Pairing falls back to password-assisted SSH if batch SSH is not yet available; it does not put the password in command arguments.

## Operational invariants

* Validate before execution: duplicate names, bad OS values, unknown links/dependencies, cycles, and conflicting `image`/`build` declarations fail early.
* Keep paths contextual: compose assets are relative to the compose file; Sandboxfile script steps are relative to the recipe.
* Keep host and guest evaluation separate: project and recipe metadata use host interpolation, while `run` and provision scripts retain guest shell semantics.
* Treat a successful marker and a synchronized managed hosts block as derived state. Content changes, peer IP changes, or VM recreation require the normal rerun/sync path.
* Compose orchestration does not bypass the ordinary lifecycle or state owners; changes to those primitives affect compose behavior too. See [VM Lifecycle](./vm-lifecycle.md).
