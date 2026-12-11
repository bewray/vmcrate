# OpenVMM platform support evidence

Checked 2026-12-10 against the current [OpenVMM guide](https://openvmm.dev/guide/user_guide/openvmm.html) and [CLI reference](https://openvmm.dev/guide/reference/openvmm/management/cli.html). Main HEAD observed: `89db53c8efc5f7e1c03175cf7199dc2b80588915`. POC uses release v0.6.0 `f5fbeb5b0eacb8540bdf2a7103d747e756260b65`; release-specific runtime not yet verified.

| Host | Documented host architecture/backend | Target implications |
|---|---|---|
| macOS | AArch64 / Hypervisor.framework (`hvf`) | M3 can use hardware virtualization for ARM64 guests, subject to POC. x64 guest on ARM64 host is not documented and should be considered unsupported until proven. |
| Windows | x64 and AArch64 / WHP | Both host architectures documented. OpenVMM's VMM-test matrix names Windows ARM64 (Hyper-V/WHP). Microsoft's Windows on Arm docs confirm local ARM64 VMs on ARM devices; Hyper-V on x64 does not support ARM64 VMs. OpenVMM documentation does not establish x64 guest execution on ARM64 WHP. [Test matrix](https://openvmm.dev/guide/dev_guide/tests/vmm.html), [Windows Arm VM guidance](https://learn.microsoft.com/en-us/windows/arm/iso) |
| Linux | x64 and AArch64 / KVM; MSHV also available | CLI says MSHV is x86_64-guest-only. |

No evidence found that OpenVMM runs x64 guests under macOS ARM HVF. The host architecture table alone does not promise arbitrary guest ISA emulation. Windows ARM64 host + ARM64 guest is supported as a documented test target, but the cited documentation gives no x64 guest-on-ARM64 WHP claim; don't assume Windows app translation provides VM ISA emulation.

**Critical POC:** On an M3 Mac, start ARM64 Linux with OpenVMM/HVF, control it over a permission-restricted Unix RPC socket, and execute a guest command via Pipette/virtio-vsock Unix relay. v0.6.0 source contains that cross-Unix relay path and a Petri host listener, but upstream Petri Incubator explicitly gates OpenVMM to x86_64 Linux and its VMM test target list omits macOS. POC must verify boot, lifecycle RPC, guest handshake, command/output/exit status, clean stop, and crash cleanup. See [guest-agent assessment](guest-agent-assessment.md). No compatibility inference from OpenHCL: its paravisor architecture is a separate mode.

Availability: upstream provides a standalone executable and CI artifacts; artifact downloads require GitHub sign-in. Parent-reported environment check: Darwin ARM64 host, no OpenVMM binary found in PATH/Homebrew. No binary was fetched or built during research.
