# Additive OpenVMM and NVX runtime plan

Status: architecture accepted; runtime adapters are not implemented or enabled in `vmcrate`. Tart and Vetu remain active. Tart deletion and automatic state/image conversion are canceled. Preserve current defaults, metadata, commands and user data.

## Architecture

Use the existing Runtime API boundary with small, explicit providers:

| Provider | Machine configurations | Current evidence |
| --- | --- | --- |
| Tart / Vetu | Existing VM functionality | Existing product behavior, preserved |
| Direct OpenVMM | Full VM; minimal and persistent microVM configurations | macOS ARM64 HVF direct-boot Linux verified at 1 vCPU/256 MiB and 2 vCPU/1 GiB; UEFI/disk and production guest agent untested |
| NVX | Linux workload microVMs with NVX layers/init/agent | Documented Rust SDK and Linux/Windows runners; no local NVX run; macOS runner not established |

A profile is a validated configuration, not a different hypervisor. Separate provider, guest OS/ISA, boot mode, machine profile and security policy. Store each environment's resolved configuration and artifact identities; do not silently change an existing environment when a preset changes. Preserve legacy aliases such as `microvm` -> Vetu; proposed profile/provider names are not working CLI options yet.

## Six phases

| Phase | Work and acceptance gate | Status |
| --- | --- | --- |
| 1. Discovery | Legacy audit, upstream/source pins, capability map, threat model, profile assessment, NVX API fit and ADRs. Architect owns decisions. | Complete for present design scope; research is evidence, not runtime certification. |
| 2. Archive & Proof of Concept | Preserve HEAD and dirty snapshot; build direct OpenVMM; verify boot, private RPC and clean teardown; verify guest transport, storage/network semantics. Separately run NVX SDK lifecycle/agent on a documented host. | Archive/build/direct boot/RPC/serial command verified. Minimal 256-MiB profile verified. Pipette cross-built but vsock exec untested. Full UEFI/disk and NVX POCs remain open. |
| 3. Runtime Integration | One narrow direct-OpenVMM adapter and explicit NVX provider boundary. Prefer documented programmatic APIs, private protocol types, pinned artifacts, per-environment state/endpoints/locks, race-resistant process ownership and crash recovery. Reject unsupported capabilities before mutation. | Not implemented. Do not force NVX into Tart's clone/IP/SSH interface or expose a selectable stub. NVX depends on its own OpenVMM revision/package. |
| 4. CLI Migration (additive integration) | Preserve existing `vmcrate` commands and Tart/Vetu behavior; design explicit provider/profile selection only for supported operations. Represent NVX's guest execution/layered filesystem honestly; no fake IP/clone/GUI support. Keep English/Russian help/docs and tests aligned. | Compatibility audit complete; no new CLI syntax implemented. |
| 5. Sandbox Features | Apply an independent restricted policy: no NIC/shares/VNC/host credentials by default; explicit CPU/RAM/disk budgets; minimal devices; guest never gets host management authority. Test host confinement and policy before hostile-workload claims. | Requirements documented; production enforcement remains open. MicroVM size does not establish security. |
| 6. Validation | QA/security review each host/architecture and provider; validate workloads, persistence, cleanup/recovery, output/status and supported features. Measure actual RSS, guest memory, overlays, startup and concurrency on safe capacity limits; compare Tart only with equivalent workloads. | Baseline 145 unit + 87 CLI tests passed in isolated copies. Real minimal OpenVMM boot verified on M3. Linux/Windows/NVX and comparative performance untested. |

## Immediate implementation sequence

1. Finish direct OpenVMM guest-agent/vsock and persistent disk/UEFI checks separately. A shell-only initrd verifies boot, not a useful AI environment.
2. Use a Linux/Windows host to validate the pinned NVX SDK plus matching OpenVMM package and guest artifacts, including agent stdout/stderr/status and lifecycle cleanup. Reject NVX on macOS before state mutation; never silently substitute another provider.
3. Implement only proven provider operations/capabilities, then explicit configuration and CLI routing. Keep metadata ownership separate; do not convert Tart images into NVX layers implicitly.
4. Run focused integration/security tests and publish only observed platform support. No automatic push, releases or external publishing.

## Records

- [External engine ADR](../../adr/0001-openvmm-external-runtime.md), [profiles ADR](../../adr/0002-openvmm-machine-profiles.md), [NVX ADR](../../adr/0003-nvx-provider.md).
- [Minimal-profile result](minimal-profile-poc.md), [initial RPC PoC](poc-report.md), [profile assessment](profile-assessment.md), [profile policy](profile-policy.md).
- [NVX source/API assessment](nvx-integration.md), [NVX adapter design](nvx-adapter-design.md), [NVX security](nvx-security.md).
- [Archive/restore](archive-restore.md), [progress](progress.md), [validation](validation.md), [benchmark plan](benchmarks.md).
