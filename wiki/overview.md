# Overview and platform matrix

`vmcrate` creates and operates VM sandboxes for software development and AI-agent work. It keeps host and guest interaction explicit: guests receive only configured shared folders, secrets are delivered separately, and the manager records security decisions.

## Host backends

| Host | Backend | Guest OS | Notes |
|---|---|---|---|
| macOS on Apple Silicon | Tart | macOS and Linux | GUI, Rosetta for Linux guests, and host directory mounts are available subject to image/backend support. |
| Linux | vetu | Linux | Headless; host directory mounts and Rosetta are not supported by vmcrate's vetu adapter. |
| Windows | none | none | QEMU is reserved, not implemented. |

A vmcrate configuration selects the default backend, and Compose services may override it individually with `backend: tart` or `backend: vetu` when that adapter is supported on the host. Tart is the default on macOS and Vetu on Linux; the Tart adapter also admits Linux, although Tart-on-Linux has no live verification here. Compose's mixed Tart/Vetu plan has shim-based Linux CI coverage, but no real mixed-backend project was run. A separate microVM runtime has been evaluated but is not integrated as a supported backend. Managed peer networking is supported only between Tart services; cross-backend links are rejected before VM creation. Nested virtualization depends on the host and hypervisor configuration; Tart guest-to-guest networking uses sibling VMs and does not require it.

## Main workflows

- Create a VM: `init → create → start → keyinstall → exec/ssh`.
- Share selected project folders with `mount`; use `sanitize` to give the guest a filtered read-only copy.
- Store credentials with `secret` or configure OAuth on the host and push short-lived access tokens.
- Describe related VMs in `vmcrate-compose.yaml`.
- Build a reusable stopped VM image from `Sandboxfile.yaml`.

See [getting started](getting-started.md) and [user-case verification](testing.md).
