# Workload modes: VM-first, agent-optional

vmcrate is a **general-purpose VM orchestrator**. Its primary job is to make
local VMs convenient: desktop VMs with a window, headless development VMs,
disposable project environments, and multi-VM projects. The isolated agent
session is one optional mode, not the product boundary.

## Modes

| Mode | Typical command | What it gives you | Limits |
|---|---|---|---|
| GUI desktop VM | `vmcrate create desk --os macos` then `vmcrate start desk --gui` | A Tart guest with a graphical window, normal SSH/exec/mounts/secrets | GUI is a Tart capability; the catalog reports it. Linux GUI through vmcrate is not live-verified. |
| Headless development VM | `vmcrate create dev --os linux` then `vmcrate start dev` | SSH-first VM for builds, tests and tools; mounts and provisioning work as usual | No window; guest networking depends on the backend. |
| Multi-VM project | `vmcrate compose -f vmcrate-compose.yaml up` | Dependency ordering, per-service backend/OS/image, managed peer networking | Managed peer networking requires Tart endpoints; vetu networking is host-local. |
| Isolated agent session (optional) | `vmcrate run --kit codex --provider NAME --workspace DIR --name agent-1` | Host-mediated broker, private workspace, pinned profile, egress grants | Host-mediated evidence is not yet a live-verified safety certification; see `docs/sandbox/beta-network-gate.md`. |

## Design rules

1. **No general VM path depends on the agent runtime.** `create`, `start`,
   `stop`, `mount`, `secret`, `provision`, `compose`, `ps`, `info`, `logs`,
   `doctor`, `exec`, `ssh` and `cp` keep working without `run`, a provider, a
   policy or the broker.
2. **GUI is a first-class capability, not an agent feature.** The sandbox
   catalog exposes `gui` per profile; `start --gui` opens a window. A profile
   that cannot display a GUI must say so instead of silently running headless.
3. **Agent features are additive.** `run`, `--policy`, `--kit`, `--skill` and
   `runs` are opt-in surfaces. Their docs and tests must not redefine normal VM
   semantics or make the agent broker a prerequisite for VM operations.
4. **Modes may share primitives but not policy.** VMs, mounts, secrets and
   compose are shared; host-mediated egress, agent action policy and skills are
   scoped to an agent session and never silently applied to ordinary VMs.

## Current surface

- `vmcrate sandboxes [--json]` lists backend/guest profiles with capabilities,
  including GUI, host mounts, Rosetta, Docker forwarding and managed networking.
- `vmcrate create --sandbox NAME` selects backend/guest/image; `vmcrate start
  NAME --gui` selects the window mode.
- `vmcrate run ...` starts the optional agent session; `vmcrate runs ...` lists
  its persisted records.

## Open convenience work

- Persist a per-VM GUI preference (`create --gui`, `start` default) so desktop
  VMs are one command after creation; this is VM ergonomics, not agent work.
- Add live GUI coverage for the supported Tart/macOS path and keep
  unverified GUI profiles marked as such.
