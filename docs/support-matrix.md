# Host and backend support matrix

The support rows describe implemented adapters and their capability gates. “Live smoke” records only checks performed in this workspace; it does not imply full feature parity.

| Host platform | Backend | Guest OS | Create and lifecycle | SSH access, secrets, provision | Host mounts | Guest networking | Status in this workspace |
|---|---|---|---|---|---|---|---|
| macOS on Apple Silicon | Tart | macOS, Linux | Supported | Supported by the command path when the image provides SSH | Supported subject to mount policy | Managed peer links supported between Tart VMs | Live Ubuntu clone/start/IP/stop/delete smoke; SSH key setup and other integrations not live-tested |
| Linux with Tart installed | Tart | macOS, Linux | Adapter host gate accepts; runtime depends on Tart support | Supported by command path when image provides SSH | Supported subject to mount policy | Managed peer links supported between Tart VMs | Only shim-based CI coverage; Linux/Tart was not live-tested |
| Linux | vetu | Linux | Supported | Supported by the command path when the image provides SSH | Rejected by vmcrate | Default Vetu network is host-local; managed peer links rejected | No Linux host or Vetu binary available for live validation; shim-based tests only |
| Any host | AVF (`apple` alias), QEMU | Not applicable | Reserved; selection fails closed | Not available | Not available | Not available | No adapter implementation |
| macOS on Apple Silicon | OpenVMM | Linux | Reserved; runtime execution blocked | Not supported via SSH/SCP (no guest IP contract yet) | Not supported | Not supported | Fail-closed adapter; no runtime integration or live validation |
| Linux | OpenVMM | Linux | Reserved; runtime execution blocked | Not supported via SSH/SCP (no guest IP contract yet) | Not supported | Not supported | Fail-closed adapter; no runtime integration or live validation |
| Windows | OpenVMM | Linux | Reserved; runtime execution blocked | Not supported via SSH/SCP (no guest IP contract yet) | Not supported | Not supported | Fail-closed adapter; no runtime integration or live validation |
| Windows host | None | Not applicable | Not supported | Not available | Not available | Not available | No Windows host adapter |

Additional capability notes:

- The names `microvm`, `micro-vm` and `microsandbox` are legacy aliases for Vetu in the current parser; they do not select a separate runtime. The Microsandbox SDK was evaluated but is not a supported backend in this matrix. `apple` aliases reserved `avf`; no `qwen` alias is recognized.
- Compose's mixed-backend selection/routing test uses Tart and Vetu shims and is configured in Linux CI; that CI job was not run from this workspace.
- Vetu is headless and vmcrate rejects GUI, host mounts, and Rosetta for it.
- Tart is the only backend accepted for vmcrate-managed Compose `links` and peer-network operations. Compose services can otherwise select Tart or Vetu independently; local image cloning across backends is rejected.
- Rosetta is a Tart/macOS-host capability for supported Linux guests. It was not exercised in the live smoke.
- Docker socket forwarding is a separate, explicit Linux-guest feature. It grants guest processes the host Docker daemon's authority. Docker CLI/daemon and a live guest forwarding check were unavailable here.
- OAuth provider flows and remote provisioning were not exercised against live services/guests.

## Host evidence

On 2026-12-10 the available host reported macOS 27.0, arm64, Tart 2.42.0, and 824 GiB free on the workspace volume. Tart listed the cached `ghcr.io/cirruslabs/ubuntu:latest` image. Vetu, Docker CLI, and a Linux host were unavailable.
