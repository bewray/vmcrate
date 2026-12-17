# Host and backend support matrix

Evidence labels are used precisely:

- **live-verified** — a real VM run performed in this workspace.
- **host-probed** — a host facility was checked, but the VM path itself was not run.
- **implemented (shim-tested)** — the code path exists and passes shim / fake-binary tests; shim tests are never live proof.

“Live smoke” records only checks performed in this workspace; it does not imply full feature parity.

## Host × backend × guest × GUI × mode matrix

| Host platform | Backend | Guest OS | GUI | Run mode | Create and lifecycle | SSH access, secrets, provision | Host mounts | Guest networking | Evidence and status in this workspace |
|---|---|---|---|---|---|---|---|---|---|
| macOS on Apple Silicon | Tart | macOS, Linux | Yes (window) | GUI + headless | Supported | Supported by the command path when the image provides SSH | Supported subject to mount policy | Managed peer links supported between Tart VMs | **live-verified**: Ubuntu clone/start/IP/stop/delete smoke (2026-12-10); SSH key setup, mounts, managed networking, secrets/OAuth, Docker transport were not live-tested |
| Linux with Tart installed | Tart | macOS, Linux | Yes (command path) | GUI + headless | Adapter host gate accepts; runtime depends on Tart's Linux support | Supported by the command path when the image provides SSH | Supported subject to mount policy | Managed peer links supported by the command path | **implemented (shim-tested)** only; no Linux host was available for a live check |
| Linux | Vetu | Linux | No — headless-only; vmcrate rejects GUI | Headless | Supported | Supported by the command path when the image provides SSH | Rejected by vmcrate | Default Vetu network is host-local; managed peer links rejected | **implemented (shim-tested)**; no Linux host or Vetu binary was available for live validation |
| Windows x86_64 / aarch64 | Hyper-V (`hyperv`, `hyper-v`) | Windows, Linux (capability tables present; guest profiles reserved) | Yes via `vmconnect` (Enhanced Session viewer) | GUI + headless | Adapter implemented: differencing clone, resource management, lifecycle, per-VM registry | SSH/SCP command path toward reported IP; guest-side integration was never exercised | Unsupported pending native NTFS ancestry checks (push-copy transport exists; not admitted) | Managed peer links rejected | **implemented (shim-tested)**; no live Windows host was available; Windows guest profiles remain reserved pending host and guest gates |
| macOS on Apple Silicon | micro (`micro`, Virtualization.framework) | Linux | No — headless | micro | vmicro VZ helper boots Linux guests | Guest access via vsock | Contract copy-in/export-diff | vsock agent transport | **live-verified**: micro guest boot and VZ path verified |
| Windows x86_64 | micro (`micro`, Hyper-V) | Linux | No — headless | micro | Hyper-V micro path uses an EFI-stub image and AF_HYPERV bridge | Guest access via AF_HYPERV | Contract copy-in/export-diff | AF_HYPERV bridge | **host-probed**: PowerShell argv planners tested; live verification needs a Hyper-V host |
| Linux x86_64 | micro (`micro`, Firecracker) | Linux | No — headless | micro | Firecracker jailer, netns, and seccomp path | Guest access via vsock-over-UDS Firecracker framing | Contract copy-in/export-diff | vsock-over-UDS Firecracker framing | **host-probed**: implementation and host setup path checked; live verification needs a KVM host |
| Any host | AVF (`apple` alias), QEMU | Not applicable | — | — | Reserved; selection fails closed | Not available | Not available | Not available | No adapter implementation |

## Profile and driver axes

`create`/`init` select the hypervisor with `--driver` (`--backend` is the
deprecated alias with the same values; passing both is a conflict). The
machine mode a VM runs in derives from that driver (or from a `--sandbox`
profile, which implies its driver) and is persisted as the per-VM `MODE=`
conf key at create time; `ps` and the TUI render it, falling back to `full`
for confs that predate M1.4.

| Driver (`--driver`) | Sandbox profile | Machine mode (`MODE=`) | Notes |
|---|---|---|---|
| `tart` | `tart-macos`, `tart-linux`, `tart-linux-rosetta` | `full` | Complete guest machine; macOS/Linux guests |
| `vetu` | `vetu-linux` | `full` | Complete guest machine; Linux guests, Linux hosts |
| `hyperv` | `hyperv-windows`, `hyperv-linux` | `full` | Complete guest machine; profiles reserved pending live host proof |
| `micro` | `micro-linux` | `micro` | microVM via the external pinned vmicro binary (`docs/micro/contract.md`); Linux guests, headless, NIC-less v1 |
| `avf` / `qemu` | — | — | Reserved; selection fails closed |

## Additional capability notes

- The microVM runtime is the separate `github.com/bewray/vmicro` project,
  consumed by this repository as an external pinned binary through the
  `micro` driver adapter (`backends/micro.rs`). The adapter is **implemented
  (shim-tested)**. The macOS Virtualization.framework path is **live-verified**.
  Windows Hyper-V and Linux Firecracker paths are **host-probed**; their live
  guest runs require Hyper-V and KVM hosts respectively.
- Full-VM tracks are Tart (macOS), vetu (Linux), and Hyper-V (Windows).
- `ps` / `list` combine the Tart and Vetu instance registries. Hyper-V registry
  enumeration in `ps` is follow-up work, not landed.
- `doctor` checks are advisory: they report host status and never fail the
  command.
- Compose's mixed-backend selection/routing test uses Tart and Vetu shims.
  Local image cloning across backends is rejected.
- Vetu is headless and vmcrate rejects GUI, host mounts, and Rosetta for it.
  Hyper-V GUI targets the `vmconnect` Enhanced Session viewer.
- Tart is the only backend accepted for vmcrate-managed Compose `links` and
  peer-network operations.
- Rosetta is a Tart/macOS-host capability for supported Linux guests. It was
  not exercised in the live smoke and is not offered by Vetu or Hyper-V.
- Docker socket forwarding is a separate, explicit Linux-guest feature over
  SSH. It grants guest processes the host Docker daemon's authority. A live
  guest forwarding check was not performed; it is not offered on Hyper-V.
- OAuth provider flows and remote provisioning were not exercised against
  live services or guests.

## Windows host compile status

The Windows compile seam sweep brought the MSVC cross-check to 0 errors:
`cargo check --locked --target x86_64-pc-windows-msvc` is green, and the pinned
CI `check-windows` job is a hard gate. This is compile evidence only; no live
Windows host run has happened.

## Host evidence

On 2026-12-10 the available host reported macOS 27.0, arm64, Tart 2.42.0, and
completed the live Ubuntu lifecycle smoke. Vetu, Docker CLI, and a Linux or
Windows host were unavailable. As of 2026-12-13, vmicro's macOS helper is
built and live VZ boot diagnosis is in progress; no live micro guest boot is
claimed.
