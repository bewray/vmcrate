# OpenVMM full-VM and microVM profile assessment

Scope: standalone OpenVMM v0.6.0, pin `f5fbeb5b0eacb8540bdf2a7103d747e756260b65`, on Apple Silicon/macOS HVF; keep Tart intact and make OpenVMM an additive backend. This is a profile feasibility assessment, not a production-isolation claim.

## Finding

OpenVMM is one VMM with configurable boot and device topologies; full VM and microVM are profiles, not separate hypervisors. The pinned v0.6.0 standalone CLI has **no `--machine microvm` selector**. Its minimal profile is achieved by omitting firmware, disk, NIC, graphics and unrelated devices and booting a Linux kernel/initrd directly. This is source-supported and the macOS ARM64 direct-boot path was actually exercised. The latest bounded POC ran the AArch64 kernel/initrd at 1 vCPU and 256 MiB, no NIC/disk/shares/VNC, reported 237104 KiB guest MemTotal and one CPU, and completed RPC teardown/quit. An earlier 2-vCPU/1-GiB boot reached `/bin/sh`. `--virtio-net none` failed because it still instantiates a PCI device and needed a missing INT#A line. Full UEFI OS boot and Pipette/vsock guest exec remain unverified on macOS.

## Candidate profiles

| Profile | Candidate v0.6.0 configuration | Evidence and boundary |
|---|---|---|
| `full-vm` | `openvmm --hypervisor hvf --uefi firmware=MSVM.fd --no-hv --no-vmbus --pcie-root-complex rc0 --pcie-root-port rc0:rp0 --virtio-blk file:/path/root.raw,pcie_port=rp0 --processors 4 --memory 4G` | Candidate only: documented AArch64 UEFI no-Hyper-V mode plus PCIe virtio disk. Requires an installed bootable guest with virtio-blk support and matching AArch64 firmware. Full UEFI OS boot and persistent disk on macOS/HVF are **not tested**. |
| `microvm` | **Recorded RPC run:** ARM64 kernel/initrd, `memory_mb=256`, `processor_count=1`, empty device list; manager/server with private Unix RPC socket. Equivalent CLI profile: `openvmm --hypervisor hvf --kernel /path/Image --initrd /path/initrd --cmdline 'console=ttyS0 rdinit=/bin/sh' --processors 1 --memory 256M --com1 console`. | RPC run actually observed 1 guest CPU, `MemTotal: 237104 kB`, guest shell, clean teardown and quit. Empty device list means no NIC/disk/share/VNC; default VMBus setting was not independently established. The CLI accepts 1 vCPU and rejects 0; 256 MiB is proven only with this supplied guest. |
| `microvm-agent` | Add `--virtio-vsock-path /private/path/vsock --virtio-vsock-bus mmio`, and boot an initrd containing the guest agent | v0.6.0 has a cross-Unix vsock-to-UDS relay; `mmio` avoids PCI INT#A dependency. Guest-agent runtime on macOS/HVF remains unverified. No authenticated product protocol is implied. |

`--processors` is validated to 1..=1024 in the CLI (actual backends can impose lower limits). Memory defaults to 1 GiB; no universal minimum is documented. The tested 256 MiB configuration is evidence for the specific supplied guest kernel/initrd only.

## Storage and snapshots

- `--virtio-blk file:/path/root.raw,pcie_port=rp0` is a candidate persistent raw-disk mapping; it needs a PCIe root complex/port and a guest that can boot from virtio-blk. File-backed disk writes persist. OpenVMM explicitly supports `--no-hv --no-vmbus` with AArch64 UEFI and PCIe/virtio devices.
- `memdiff:file:...` is a RAM-backed differencing layer: writes are discarded between runs. It is suitable for disposable/test disks, not a persistent VM disk or a portable clone. `file:` is the documented normal persistent-storage choice. VHDX differencing chains are a separate disk-format feature and should be validated with the chosen host/backend.
- OpenVMM snapshots capture guest RAM, device state and a manifest. They require file-backed RAM (`--memory size=1G,file=/same-fs/vm-memory.bin`) and `save-snapshot <dir>`; backing file and snapshot directory must share a filesystem. Save leaves the VM paused and must be followed by shutdown. Restore requires matching CPU/memory and boot/device configuration, consumes the snapshot's live `memory.bin`, and is one-shot. The snapshot is **not a disk image export**; coordinate disk persistence/snapshotting separately.

## NVX and limits

NVX is an OpenVMM-based implementation with a dedicated `--machine microvm` fixed topology and layered guest images; this is NVX behavior/fork work, not a v0.6.0 OpenVMM CLI capability. Its documented runtime backends are Linux KVM/MSHV and Windows WHP, so it does not prove macOS/HVF support. Reuse its profile ideas only after pinning and checking the NVX/OpenVMM source pair. A small device list alone is not proof of hostile-workload isolation, resource controls, authenticated guest exec, or production security.

## Primary sources

- [Pinned v0.6.0 boot configurations](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/user_guide/openvmm/vm_configurations.md), [CLI](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/reference/openvmm/management/cli.md), [runtime examples](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/user_guide/openvmm/run.md)
- [Pinned snapshot contract](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/user_guide/openvmm/snapshots.md), [storage layers](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/reference/backends/storage.md), [memory backing](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/reference/architecture/openvmm/memory-backing.md)
- [Current OpenVMM host support](https://openvmm.dev/guide/), [current NVX runtime flags](https://github.com/microsoft/nvx/blob/dev/doc/run.md)
