# OpenVMM evaluation progress

## Decision and scope

Phase 1 (Discovery) is complete; ADR 0002 accepts an additive OpenVMM backend with multiple machine configurations. Tart and Vetu remain active. Tart deletion and retirement are canceled. Preserve their source, installation, VM data, images and configuration. OpenVMM is not yet an implemented/supported backend; no proposed profile name or CLI syntax is shipped.

## Preserved baseline

- Original HEAD: `ac098769bfc012da37f47ecacc2d7314972e15ab`; archive branch: `archive/tart-runtime`.
- Integration branch/worktree: `feat/openvmm-runtime`, overlaid with the separately preserved dirty baseline; no commit or push.
- Existing user working tree and ignored directories preserved; see [archive/restore](archive-restore.md).
- Baseline validation in isolated copies: 145 unit tests and 87 CLI tests passed. These are not OpenVMM tests.

## Phase 2: Archive & POC

- Candidate OpenVMM v0.6.0: `f5fbeb5b0eacb8540bdf2a7103d747e756260b65`; scoped upstream package bootstrap and macOS ARM64 release build completed.
- At 2 vCPU/1 GiB, direct Linux boot, CapabilitiesVM/CreateVM/ResumeVM/TeardownVM/Quit RPC, and a serial shell command succeeded. The harness omitted the NIC; this is not a Pipette/vsock guest-agent execution.
- The [minimal-profile check](minimal-profile-poc.md) verified 1 vCPU/256 MiB, guest MemTotal 237104 kB and 1 CPU, with no NIC/disk/shares/VNC and successful RPC teardown/quit. No PoC process remains. This is not a memory-footprint benchmark.
- ARM64 Linux Pipette build completed, but vsock handshake/command execution is untested.
- No full VM UEFI/disk boot, persistent microVM disk test, or disk/image compatibility test has been done. Minimal kernel/initrd shell boot is a feasibility check, not a useful production workload.
- VM runs are evaluation evidence only, not product support. No comparative VM benchmark exists; Linux/Windows host execution remains untested.

## Next gated work

1. Complete the Pipette/vsock guest-agent test; minimal-profile boot evidence is recorded.
2. Separately test full VM UEFI firmware plus bootable disk/image and persistent microVM storage before exposing those profiles.
3. Complete host endpoint, lifecycle cleanup, process confinement and security policy review before runtime integration.
4. Add the OpenVMM backend and any profile CLI/configuration without removing or changing existing Tart/Vetu workflows.
5. Validate each advertised profile and host/architecture combination independently; do not infer resource or performance values from successful boot alone.

See the [migration plan](migration-plan.md), [profile policy](profile-policy.md), [POC report](poc-report.md), and [validation log](validation.md).

## Revised provider plan

OpenVMM supports configurable full-VM/microVM shapes; only direct-boot configurations have been exercised. NVX is added as an explicit optional Linux-workload provider in ADR 0003, with its own SDK/engine/artifact pins and capability semantics. No selectable NVX adapter, full-UEFI image path or new CLI option is implemented. NVX runs and Linux/Windows hosts remain untested. See migration-plan.md for the revised six-phase sequence.
