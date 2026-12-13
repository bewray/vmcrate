# OpenVMM disk and UEFI boot spike (B1.3)

**Result: v1 scope is narrowed to direct-kernel boot only.** The pinned OpenVMM v0.6.0 *documents* a UEFI path (`--uefi firmware=<FILE>`, mu_msvm firmware) and persistent disks (`--disk file:<DISK>,on=<controller>`), but this workspace has never run a UEFI boot, a persistent-disk boot, or the combined `--rpc` + boot-argv launch. A shim-tested `full-vm` argv would be a paper capability (playbook rule 5: shim tests are never live proof) with no firmware artifact, no bootable guest image, and no live gate behind it. The `full-vm` profile therefore stays fail-closed (its error names this report), and `microvm-persistent` is documented honestly as a raw-disk copy whose argv awaits the live host gate. Rationale and reopen conditions below.

Pin: tag `openvmm-v0.6.0`, commit `f5fbeb5b0eacb8540bdf2a7103d747e756260b65` (same pin as `poc-report.md`). Checked 2026-12-12.

## What the pinned v0.6.0 documents

Verified 2026-12-12 against the pinned guide sources listed at the end. Labels: `documented` = read in the pinned docs this spike; `example` = appears in a pinned runnable example. Nothing in this section is `live-verified` on a macOS/HVF host except where attributed to `poc-report.md` / `minimal-profile-poc.md`.

UEFI boot:

- `--uefi` exists: "Boot using mu_msvm UEFI", comma-separated options including `firmware=<FILE>` and `console=<default|com1|com2|none>` (`cli.md`, `documented`). Booting `--uefi` without a firmware file or the `AARCH64_OPENVMM_UEFI_FIRMWARE` / `X86_64_OPENVMM_UEFI_FIRMWARE` env vars fails with "must provide uefi firmware when booting with uefi" (`run.md`, `documented`).
- Default `--uefi` "implicitly enables Hyper-V enlightenments and VMBus" (`vm_configurations.md`, `documented`). The pinned UEFI disk example rides VMBus SCSI: `--vmbus-scsi id=scsi0` + `--disk memdiff:path/to/disk.vhdx,on=scsi0` (`run.md`, `example`).
- `--no-hv` "Boots AArch64 UEFI without exposing Hyper-V enlightenments"; it requires `--no-vmbus` and conflicts with `--hv`, `--vtl2`, `--get`, `--pcat` (`cli.md`, `documented`). `--no-vmbus` disables "the VMBus server and all VMBus devices" and is documented as **incompatible with `--disk`** (`cli.md`) — in that mode disks must attach through PCIe devices such as `--virtio-blk file:/path/to/disk.raw,pcie_port=rp0`; `--pcie-root-complex`, `--pcie-root-port`, and `--virtio-blk` all exist in the pinned CLI (`cli.md`, `documented`).

Disks and controllers:

- `--disk` documented signature: `--disk file:<DISK>,on=<name>` — "Attaches a disk to the named controller"; the controller is created first, e.g. `--vmbus-scsi id=<name>` (`cli.md`, `documented`). **Every pinned example names a controller (`on=`); no default-controller behavior for direct kernel boot is documented.** The bare `--disk file:<path>` form used by today's adapter appears in no pinned example.
- `memdiff:` is "a memory-backed 'differencing disk' shim between the VMM and the backing disk image" whose writes "are not persistent between runs"; use `file` "for persistent storage" (`run.md`, `documented`). `memdiff:file:` composition and a PCAT `--ide memdiff:file:...` form also appear (`vm_configurations.md`, `example`).
- Allowed backing files: "a flat binary image" (raw), fixed VHD1 anywhere, dynamic/differencing VHD1 on Windows, VHDX (`cli.md`, `documented`); on Linux, raw files default to an io_uring-backed path with an optional `;direct` cache-bypass suffix (`cli.md`).
- Memory: `-m 160MB` appears in the pinned CLI reference and `-m 2GB` in `run.md` — the size-suffix form, including the `MB` unit the adapter emits, is `documented` (live flag acceptance still unproven).

Direct kernel boot (the v1 path):

- `--kernel <PATH>` (uncompressed vmlinux, not bzImage), `--initrd <PATH>`, `-c/--cmdline <STRING>` ("Extra kernel command line options, such as root=/dev/sda") (`run.md`, `documented`).
- `live-verified` in this workspace: direct-kernel CLI boot reached a guest shell on the M3 Max (`poc-report.md`) and the 1 vCPU / 256 MiB RPC profile completed a full lifecycle (`minimal-profile-poc.md`). Not `live-verified`: the combined `--rpc path=…` + CLI boot argv the adapter spawns (flagged in `src/backends/openvmm.rs` since B1.2), any disk attachment, and any UEFI boot.

## What the UEFI/disk argv would look like (candidates — all unverified)

Two viable shapes survive the pinned CLI facts. Both need a GPT/ESP raw image with an AArch64 UEFI bootloader, a pinned firmware file, and verification that boot config via CLI argv composes with `--rpc` mode.

Shape 1 — documented UEFI/VMBus SCSI path (guest needs Hyper-V enlightenments + `hv_storvsc`, `root=/dev/sda`):

```sh
openvmm --uefi firmware=<MSVM.fd> \
  --vmbus-scsi id=scsi0 --disk file:<root.raw>,on=scsi0 \
  --com1 console --processors <N> --memory size=<MiB>M
```

Shape 2 — `--no-hv --no-vmbus` + PCIe virtio-blk (the `profile-assessment.md` candidate; every flag exists in `cli.md`, but the combination has no pinned end-to-end example; guest needs virtio-blk, `root=/dev/vda`):

```sh
openvmm --uefi firmware=<MSVM.fd> --no-hv --no-vmbus \
  --pcie-root-complex rc0 --pcie-root-port rc0:rp0 \
  --virtio-blk file:<root.raw>,pcie_port=rp0 \
  --com1 console --processors <N> --memory size=<MiB>M
```

Neither shape can be promoted past `candidate`: see the risk list.

## `microvm-persistent`: needs vs implemented today

Needs (ADR-0002): direct kernel + a validated root disk whose writes survive stop/start, with honest persistence semantics.

Implemented today in `src/backends/openvmm.rs` (`implemented (shim-tested)`; no disk item below is `live-verified`):

- Manifest `DISK` entry + optional `SHA256_DISK` digest, fail-closed validation (`load_manifest`).
- `clone` makes a **private raw-disk byte copy** into the instance dir (`std::fs::copy`, reflink fast path where the filesystem provides one) — the instance owns its disk; the cache/bundle can be removed independently.
- `plan_boot_args` emits `--disk file:<path>` for `microvm-persistent` (persistent layer per `run.md`) and routes a stray disk under `microvm-minimal` through `memdiff:` so writes never persist; persistent-without-disk fails closed; profile resolution honors an explicit `PROFILE` or derives from the artifact set.

Gaps this spike adds to the record:

- No guest has ever booted with a disk in this workspace: the persistence claim rests on `run.md`'s `documented` `file:` semantics, not observation.
- **Argv shape gap:** the adapter's bare `--disk file:<path>` / `--disk memdiff:<path>` omits `on=<controller>`; the pinned signature names a controller (`--vmbus-scsi id=…`) in every example and documents no default controller, so the bare form may be rejected by the pinned binary. Correcting the argv (add `--vmbus-scsi id=scsi0` + `,on=scsi0`, adjust `root=` expectations to `/dev/sda`) is deliberately **not** done in this task: an argv redesign must be validated by the live gate, which observes real device naming.
- No disk provisioning path: the backend neither creates nor grows raw disks (the bundle must ship the disk; `set_disk_size` fails closed).
- No disk-content validation: the manifest checks presence/digest, not that the disk holds a filesystem the `CMDLINE`'s `root=` can mount; `root=` device naming (sda vs vda) depends on the attach controller and is unpinned until the live gate.

## Risks (UEFI / full-vm)

1. **No live evidence.** No UEFI boot, no persistent-disk boot, and no combined `--rpc` + boot-argv launch has run here (`poc-report.md`, `minimal-profile-poc.md`, `progress.md` agree).
2. **Firmware provenance.** `--uefi` boots mu_msvm firmware. The PoC's `cargo xflowey restore-packages aarch64` already materialized `firmware-RELEASE-AARCH64-CLANGPDB.tar.gz` (mu_msvm v26.0.56; SHA-256 in `poc-report.md`), but the exact file to pass (`MSVM.fd`), its standalone usability, its hash pin, and its redistribution licensing are unreviewed; upstream ships it as a build/test artifact.
3. **No guest image.** vmcrate has no bootable AArch64 UEFI raw-disk image and no digest can be pinned honestly (the x86_64 guest profile's base image is a deliberate placeholder). Tart/Vetu images are not convertible: ADR-0002 forbids implicit image conversion, and their disk contents are not UEFI-bootable OpenVMM raw disks.
4. **Guest driver dependency split.** Shape 1 needs Hyper-V enlightenments/`hv_storvsc` in the guest; shape 2 needs virtio-blk plus a PCIe topology whose end-to-end example is not pinned. mu_msvm (a Mu-based Hyper-V firmware) booting an AArch64 Linux distro is plausible but unverified.
5. **RPC composition.** The supervisor launches `openvmm --rpc path=… <argv>`; whether UEFI boot config via CLI argv composes with `--rpc` mode is unverified (direct-kernel composition is already an open live-gate item).
6. **NVRAM/secure boot.** The pinned CLI documents no UEFI variable-store option; cross-restart boot-entry persistence is unknown.
7. **Console.** `--uefi console=<default|com1|com2|none>` exists (`cli.md`), but which value routes firmware output to the vmcrate serial channel is unpinned.

## Recommendation: narrow scope (option b)

**v1 ships direct-kernel boot only.** Capability-matrix consequences:

- OpenVMM v1 = headless microVM only, two profiles: `microvm-minimal` (direct kernel + initrd, ephemeral `memdiff:` disk) and `microvm-persistent` (direct kernel + private raw-disk copy, `--disk file:`). Both remain `implemented (shim-tested)`; all disk/`--rpc` argv claims await the live host gate.
- `full-vm` is out of scope for v1 and stays fail-closed: `resolve_profile` refuses `PROFILE=full-vm` with an error naming this report. No UEFI firmware boot, no OS-image import/conversion, no GUI/VNC from the OpenVMM backend.
- Unchanged existing gates: no managed networking, no host mounts, no disk resize, no snapshots; headless control channel only (`ip` is `None` by contract).
- Guest bundles remain direct-kernel bundles (`KERNEL`/`INITRD`/`CMDLINE`[/`DISK`]); **no OCI base-image digest is honestly pin-able for this design** — the x86_64 profile placeholder stays untouched.
- Full GUI VMs remain Track A (Tart done, Vetu done, Hyper-V adapter landed): nothing user-visible is lost by the narrowing.

A shim-tested `full-vm` argv plan (option a) was rejected: it would multiply unverified argv shapes with zero bootable images to point them at, and per playbook rule 5 it could never honestly flip a capability label inside this window.

## Reopening `full-vm` later (a follow-up task; all gates required)

1. Pin the firmware: exact mu_msvm AArch64 file + SHA-256 + license/redistribution review; decide `--uefi firmware=` vs `AARCH64_OPENVMM_UEFI_FIRMWARE`.
2. Produce/pin a digest-addressed bootable AArch64 UEFI raw image (the arm64 Tart profile's pin pattern).
3. Live gate on HVF: run one candidate shape to a guest shell over serial; record the `--rpc` composition result and the serial console value used.
4. Fix the disk argv against observed device naming (`on=<controller>` attach) for both the persistent and UEFI paths.
5. Only then implement a `FullVm` machine-profile variant + shim tests and flip the fail-closed gate. Shim tests alone never flip it.

## Evidence labels

| Claim | Label |
|---|---|
| v0.6.0 boots direct kernel+initrd via CLI and RPC on macOS HVF | `live-verified` (`poc-report.md`, `minimal-profile-poc.md`) |
| `--uefi`/`--vmbus-scsi`/`--no-hv`/`--no-vmbus`/`--virtio-blk`/`--disk …,on=` exist in the v0.6.0 CLI | `documented` (pinned `cli.md`/`run.md`, this spike) |
| `file:` persistent / `memdiff:` ephemeral disk semantics | `documented` (`run.md`) |
| `--rpc` + CLI boot argv launches a managed VM | implemented (shim-tested); live unverified |
| vmcrate `microvm-persistent` argv boots a disk | implemented (shim-tested); live unverified; bare form deviates from the pinned `on=` signature |
| UEFI boots any guest | candidate — never run |
| `full-vm` profile | fail-closed (this report) |

## Sources

- [CLI reference (pinned)](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/reference/openvmm/management/cli.md) — `--uefi`, `--disk …,on=`, `--vmbus-scsi`, `--no-hv`/`--no-vmbus`, `--pcie-*`, `--virtio-blk`, `-m 160MB`, raw/VHD/VHDX forms
- [Runtime examples (pinned)](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/user_guide/openvmm/run.md) — `--uefi firmware=`, memdiff vs file, direct-kernel flags, `must provide uefi firmware` error, firmware env vars
- [Boot configurations (pinned)](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/user_guide/openvmm/vm_configurations.md) — UEFI/VMBus implication, PCAT `--ide memdiff:file:` form
- Workspace: `poc-report.md`, `minimal-profile-poc.md`, `profile-assessment.md`, `profile-policy.md`, `progress.md`, `docs/adr/0002-openvmm-machine-profiles.md`, `src/backends/openvmm.rs`
