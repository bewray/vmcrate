# OpenVMM macOS ARM64 phase 2 gate

**Result: boot and externally managed endpoint proven for one bounded guest.** This confirms that OpenVMM is technically viable for further adapter work on this host; it does not establish feature parity or a production replacement for vmcrate's current backends.

## Upstream support and pin

Checked upstream source tag `openvmm-v0.6.0`, commit `f5fbeb5b0eacb8540bdf2a7103d747e756260b65`. Its official platform table lists macOS/AArch64 with Hypervisor.framework. The v0.6.0 default `openvmm` features include `virt_hvf`; the entry crate enables gRPC and ttrpc. `.cargo/config.toml` sets the arm64 macOS minimum to 13.0 and routes execution through `build_support/macos/sign_and_run.sh`, which signs the binary with `com.apple.security.hypervisor`.

Official source references, pinned to the tested revision:

- [Supported host platforms](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/user_guide/openvmm.md)
- [Build prerequisites and `cargo xflowey restore-packages`](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/dev_guide/getting_started/build_openvmm.md)
- [Linux direct boot and sample kernel](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/user_guide/openvmm/run.md)
- [Unix-socket gRPC/ttrpc management API](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/reference/openvmm/management/grpc.md)
- [Management lifecycle and single-VM-per-process limit](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/reference/openvmm/management.md)

## Host and build evidence

Host reported `Darwin 27.0`, `arm64`, Apple M3 Max, 36 GiB RAM, 819 GiB free disk. Initially, `openvmm`, `protoc`, and `vetu` were absent from PATH (the last was not needed for this test). A first main-branch build at `89db53c8efc5f7e1c03175cf7199dc2b80588915` stopped because upstream's pinned `.packages/.../protoc` was not restored; full output is `openvmm-build.log`. This was a missing project prerequisite, not an HVF failure.

Reproducible pinned setup/build, from `runtime/upstream-v0.6.0`:

```sh
cargo xflowey restore-packages aarch64
cargo build -p openvmm --release
cargo run -p openvmm --release -- --help
```

The official restore command fetched `mu_msvm` firmware v26.0.56 and ARM64 `openvmm-deps` v0.3.0-198 artifacts, including sample Linux 6.18 kernel and test initrd. SHA-256 of the archives used:

| Artifact | SHA-256 |
| --- | --- |
| `firmware-RELEASE-AARCH64-CLANGPDB.tar.gz` | `669b56d5126de77c9899cc2fa6856b52b45295d299228fe24935afeb4bc36f82` |
| `openvmm-deps.aarch64.0.3.0-198.tar.gz` | `4b8a40eedee9f666ba325149b4d802a98a2eff0a2eae2c392af270e7aa1ca76c` |
| `openvmm-test-initrd.aarch64.0.3.0-198.tar.gz` | `54fd08d6af0df3822d5200378cf629b6b079f7255a5a3cef58ad5e215ea77af0` |
| `openvmm-test-linux-6.18.aarch64.0.3.0-198.tar.gz` | `e384b0ccefde3c190aa7fa731118befe70a277c80b32eee945fe05f5e6963c6f` |

Build output is preserved in `openvmm-v0.6.0-build-clean.log` (success). The signing wrapper's applied Hypervisor entitlement was confirmed with `codesign -d --entitlements :- target/release/openvmm`.

## Actual VM and external-control run

The direct CLI smoke used two vCPUs, 1 GiB RAM, official ARM64 sample kernel/initrd, no network device, and no host mounts. It reached `Run /bin/sh as init process`; Ctrl-Q then `q` in the OpenVMM console stopped it. Full interactive output was captured in the conversation tool result; the non-interactive run transcript is `openvmm-boot-pty-full.log` and confirms boot, but its automated console-quit keystrokes timed out. The RPC run below is the clean lifecycle proof.

For RPC, the server ran with a Unix socket inside a mode-0700 directory and `umask 077`:

```sh
umask 077
./target/release/openvmm --rpc path=/Users/zvladimir/Dev/Infra/tartctl-openvmm-work/runtime/rpc-poc/run/openvmm.sock
```

The separate Rust client in `rpc-poc/` uses upstream v0.6.0's generated `openvmm_ttrpc_vmservice` messages and `mesh_rpc::client::UnixDialier`. It called `CapabilitiesVM`, then `CreateVM` (1 GiB, 2 processors, Linux direct boot, serial only), `ResumeVM`, and issued `echo $((1234567*3))` over the guest serial console. Output included `3703701`, confirming command execution. It finished with `TeardownVM` and `Quit`.

Captured evidence: `rpc-poc-client3.log`, `rpc-poc-server3.log`, client source and lockfile under `rpc-poc/`, build logs `rpc-poc-build*.log`. The final server exited through RPC Quit; no OpenVMM VM or server process remains. An earlier `--virtio-net none` attempt failed `missing PCI INT#A line` because that option creates a PCI virtio device on the direct-boot configuration. Omitting the NIC entirely produced a network-device-free guest. RPC `CreateVM` creates the guest paused; the client must call `ResumeVM` explicitly.

## Scope and migration limits

- Only macOS 27 arm64 with a Linux ARM64 direct-boot sample guest was exercised. No Tart code, VM, image, or state was read or changed.
- `--rpc` is OpenVMM's Unix-socket manager API, but its schema and compatibility are explicitly evolving. The v0.6 API runs one VM per OpenVMM process; a vmcrate manager would need process supervision plus a pinned protocol adapter.
- The sample initrd contains BusyBox shell, not the Pipette guest agent. Serial command execution worked, but SSH/SCP readiness, the project's guest-agent contract, images, persistent disks, snapshots, mounts, networking, secrets/OAuth, and Compose/build flows were not validated.
- The build is an upstream source build, not an available signed macOS release binary. The only validated boot path here used the project's official sample kernel/initrd, not a guest image import path.
- Current project dependency restoration downloaded only upstream release artifacts; no global package-manager installation occurred. The temporary RPC harness and all logs/artifacts remain under `runtime/` outside the project integration worktree.
