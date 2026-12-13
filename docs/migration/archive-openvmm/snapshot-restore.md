# OpenVMM save/restore and snapshot fast-start spike (B3.2 research note)

**Result: the pinned v0.6.0 documents Firecracker-style primitives — file-backed
guest RAM, a `save-snapshot` console command, a `--restore-snapshot` CLI flag,
and `SaveVM`/`RestoreVM` RPCs — but nothing here has ever saved or restored a
VM, and vmcrate's headless `--rpc` argv-boot shape has no pinned path to either
surface yet.** The 1–2 s warm-ready target is unmeasured on both the plain
direct-kernel path and the snapshot path; no number in this note is
`live-verified`. This note changes no code and flips no capability label.

Research-only spike; complements `disk-uefi-report.md` (B1.3) without
modifying it. The image-bundle half of B3.2 lives in
`guest/images/microvm/` (build recipe + manifest template + README, all
unexecuted). Prior workspace record: `profile-assessment.md` already
documented the console `save-snapshot` path and its filesystem rules; the
**new delta in this note is the RPC surface** (`SaveVM`/`RestoreVM` in the
management API the vmcrate supervisor dials) and the fast-start feasibility
assessment against vmcrate's shape.

Pin: tag `openvmm-v0.6.0`, commit
`f5fbeb5b0eacb8540bdf2a7103d747e756260b65` (same pin as `poc-report.md` /
`disk-uefi-report.md`). Checked 2026-12-12. Labels follow
`docs/support-matrix.md`: `documented` = read in the pinned docs/sources
this spike; `implemented` = code exists in this repo (shim-tested only);
`live-verified` = ran here (none of the snapshot claims qualify).

## What the pinned v0.6.0 offers for save/restore

Three surfaces, all `documented`, none `live-verified` in this workspace.

### 1. Memory backing (the prerequisite for all three)

`--memory <SPEC>` (pinned `cli.md`) supports `file=<PATH>` — "use an
existing file as the guest RAM backing file. This is used by snapshots" —
alongside `size=`, `shared[=on|off]` (default **on**), `thp`, `hugepages`
and friends. `--memory-backing-file` survives as a deprecated alias. A
snapshot therefore always rides **file-backed, shared-by-default** guest
RAM; plain `-m 256MB` (what vmcrate's `plan_boot_args` emits today) is not
snapshot-capable. `--restore-snapshot <DIR>` "restores RAM and device state
from a snapshot", reads `<DIR>/memory.bin`, and **conflicts with explicit
memory backing files** (pinned `cli.md`).

### 2. Console command + CLI restore (the documented end-to-end pair)

`profile-assessment.md` recorded this path; summarized here for
completeness from the pinned `snapshots.md`:

- There is **no `--snapshot` flag**. Save is the interactive console
  command `save-snapshot <DIR>`, run against file-backed memory.
- OpenVMM hard-links the memory backing file into the snapshot as
  `memory.bin` — backing file and snapshot dir must be on the **same
  filesystem**; the target dir "must not already exist, so existing data is
  never overwritten".
- Files produced: `manifest.bin` (protobuf metadata: architecture, memory
  size, VP count, page size), `state.bin` (serialized device state),
  `memory.bin` (the hard-linked RAM).
- After saving, "the VM remains **paused** and resume is blocked"
  (resuming would mutate guest RAM through `memory.bin` and corrupt the
  snapshot); the save is followed by `shutdown`.
- Restore: `--restore-snapshot <DIR>` opens `memory.bin` **in place**, so
  "a snapshot can be restored only once" unless the directory is copied
  first. The same boot/device flags used at save time must be re-specified
  — snapshots store device **state**, not configuration — and
  `--memory`/`--processors` must match the manifest or OpenVMM refuses to
  start. A configured device missing from the snapshot errors
  "restore failed: unknown unit name".
- Device coverage: **serial is in the supported set** (as are the ISA
  chipset, IDE, TPM, framebuffer, most virtio); unsupported devices make
  saving fail with `SaveError::NotSupported` — notably **PCIe root
  complex**, NVMe, PCAT BIOS, virtio-9p/fs/**console**. Snapshots are not
  portable across architectures.

### 3. RPC management API (the surface vmcrate actually dials) — new delta

The pinned management-API reference (`grpc.md`; authoritative definition
`vmservice.proto`, the service the PoC exercised as
`openvmm_ttrpc_vmservice`) documents, beyond the lifecycle ops the PoC
used (`CreateVM`, `ResumeVM`, `TeardownVM`, `Quit`, `CapabilitiesVM`):

- **`SaveVM`** — compound operation: pauses the VM and writes
  `manifest.bin`, `state.bin`, `memory.bin` to a requested directory.
  Requires `MemoryConfig.backing_file_path`; the implementation "hard-links
  that backing file into the snapshot". After a successful save the VM
  cannot be resumed and should be torn down. Each save yields a snapshot
  id (in `manifest.bin` and `SaveVMResponse.snapshot_id`).
- **`RestoreVM`** — builds a VM from a snapshot directory plus a
  compatible `VMConfig`. Device configuration is **not** stored in the
  snapshot and must be supplied by the caller. `memory.bin` becomes the
  mutable guest memory, so `backing_file_path` must **not** be set, and "a
  snapshot can be restored only once". Optional `expected_snapshot_id` is
  validated against the manifest; an optional `resume` flag starts the VM
  immediately (otherwise it is created paused).
- `PauseVM` / `ResumeVM` are listed as supported RPCs (no further detail in
  the pinned page).
- Stability: "The API continues to evolve, and compatibility between
  releases is not guaranteed." Same one-VM-per-process process model as the
  PoC documented.

## Feasibility of a Firecracker-snapshot-style fast start

What Firecracker does: boot once, pause + snapshot RAM/device state to
files, then per microVM launch a fresh process that maps the memory file
(copy-on-write) and resumes — guest boot cost is paid once, warm start is
file mapping + device restore. The OpenVMM analogue for vmcrate would be:

1. **Donor (once per image × arch × openvmm-build):** boot the prebaked
   minimal bundle (`guest/images/microvm/` story) with file-backed memory,
   let the relay come up, and save the snapshot **with the relay idle at a
   clean protocol frame boundary** — right after boot, before any EXEC.
   (A mid-protocol snapshot would bake half a frame into `state.bin`;
   console framing state is guest device state. This is a hard rule for
   any future save path, not an optimization.)
2. **Per instance:** copy the snapshot dir to a private location
   (restore mutates `memory.bin` in place — restore-once), launch
   `openvmm --rpc path=... --restore-snapshot <dir> <same device flags>`
   or call `RestoreVM` over RPC with `resume`, then PING-probe the serial
   channel as today.

Why the **minimal direct-kernel bundle** is the right donor: its device set
is nearly empty — no NIC (the adapter omits the device entirely), no disk
under `microvm-minimal`, no PCIe root complex (which save/restore does not
support), and serial is in the supported set. On paper nothing in the
unsupported-device list bites this profile.

### Honest gaps between that sketch and this workspace

1. **No live evidence at all.** No VM has ever been saved or restored here;
   every claim above is `documented`. The direct-kernel boot itself is
   `live-verified`, but never with file-backed memory or `--memory file=`.
2. **`--rpc` composition, twice over.** vmcrate spawns
   `openvmm --rpc path=... <boot argv>`; neither `--rpc` + CLI boot argv
   (already an open BLIVE item) nor `--rpc` + `--restore-snapshot` argv has
   ever been observed to compose. No pinned example combines `--rpc` with
   any boot or restore flag.
3. **No save path in vmcrate's shape.** `SaveVM` needs file-backed memory
   at VM creation; the supervisor's argv today is plain
   `-m <N>MB` (`plan_boot_args`). Either a `--memory size=<N>MB,file=<path>`
   argv extension or a `CreateVM`+`SaveVM` RPC flow would have to be pinned
   by a live gate first — deliberately **not** implemented in this spike
   (no code changed; argv redesigns are live-gate property per B1.3).
4. **Restore-once ⇒ per-start private copy.** The snapshot dir must be
   copied per instance start. On APFS (macOS HVF host) `clonefile`/CoW
   should make a 256 MiB `memory.bin` copy near-instant; on Linux it needs
   reflink/FICLONE support or falls back to a real copy. Unmeasured — this
   cost is exactly the kind of thing B3.5 benchmarks must capture before
   any "fast" claim.
5. **Snapshot identity is pinned to the openvmm build.** `state.bin` is an
   internal format and the RPC API carries no cross-release compat
   guarantee: any binary bump invalidates prebaked snapshots. A future
   snapshot cache would need to key entries by binary identity (digest),
   the same discipline as the image cache — unimplemented, noted as design
   input only.
6. **Per-architecture donors.** Snapshots are not portable across
   architectures; an x86_64 donor does not help the arm64 live gate or
   vice versa.
7. **Shared-by-default memory.** File-backed guest RAM defaults to
   `shared=on`; the interaction of shared file-backed RAM with HVF on
   macOS (the only host this workspace has live-booted) is unpinned.

## The honest gap to the 1–2 s warm-ready target

- **The plain direct-kernel path may not need snapshots at all.** The RPC
  socket became ready "well inside a second" in the live PoC
  (`minimal-profile-poc.md` / `poc-report.md`) — that is *socket-ready*,
  not *guest-ready*. vmcrate's readiness signal is a PING reply through the
  relay, which additionally costs guest boot + python3 startup, and that
  end-to-end time has **never been timed here**. A tiny kernel + initramfs
  on HVF/KVM is plausibly sub-second, but "plausibly" is not evidence:
  measuring it is cheap and should precede any snapshot machinery (one
  live gate, no new argv).
- **The snapshot path trades boot cost for copy+restore cost.** Its
  plausible win is skipping kernel and interpreter startup entirely; its
  plausible cost is the per-start dir copy (gap 4) plus device restore.
  Neither term has a number in this workspace, so which path meets 1–2 s
  **is unknown**. The B1.3 discipline applies: shim-level argv without a
  live gate would be a paper capability, and so would a performance claim.
- **Recommended gate order** (all future tasks; nothing here executes
  them): (1) live-boot the minimal bundle and time PING-ready cold (BLIVE
  extension); (2) pin the file-backed-memory argv and prove
  `SaveVM`/`RestoreVM` over `--rpc` with the relay idle; (3) only if the
  cold number misses the target, build the snapshot cache (binary-identity
  keyed) and benchmark it in B3.5's matrix.

## Capability consequences (unchanged by this spike)

- `microvm-minimal` / `microvm-persistent` and the adapter surface are
  untouched: no new `Backend` methods (snapshot verbs would be a public
  contract change requiring their own task), no snapshot cache, no
  file-backed-memory argv.
- The existing fail-closed gates stand: no snapshots in the adapter today
  (capability-matrix row unchanged), no managed networking, no host mounts,
  no disk resize.
- Evidence labels:

| Claim | Label |
|---|---|
| v0.6.0 has `--memory file=`, `save-snapshot`, `--restore-snapshot`, `SaveVM`/`RestoreVM`, `PauseVM`/`ResumeVM` | `documented` (pinned `cli.md` / `snapshots.md` / `grpc.md`, this spike) |
| Snapshot file set (`manifest.bin`/`state.bin`/`memory.bin`), same-FS + restore-once + paused-after-save semantics | `documented` (pinned `snapshots.md` / `grpc.md`; console path also in `profile-assessment.md`) |
| Serial save/restore-supported; PCIe root complex, virtio-console unsupported | `documented` (pinned `snapshots.md`) |
| vmcrate boots file-backed memory, saves, or restores a VM | never run — candidate |
| `--rpc` + `--restore-snapshot` argv composition | candidate — unverified (same class as the open `--rpc` + boot-argv BLIVE item) |
| Direct-kernel cold PING-ready < 1–2 s | unmeasured — no evidence either way |

## Sources

- [CLI reference (pinned)](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/reference/openvmm/management/cli.md) — `--restore-snapshot`, `--memory file=`, deprecated `--memory-backing-file`
- [Snapshots guide (pinned)](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/user_guide/openvmm/snapshots.md) — `save-snapshot`, file set, same-FS, paused-after-save, restore-once, device support lists
- [Management API (pinned)](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/reference/openvmm/management/grpc.md) — `SaveVM`/`RestoreVM`/`PauseVM`/`ResumeVM`, backing-file rules, API-stability warning
- [Runtime examples (pinned)](https://github.com/microsoft/openvmm/blob/f5fbeb5b0eacb8540bdf2a7103d747e756260b65/Guide/src/user_guide/openvmm/run.md) — no `--rpc` composition examples; `memdiff` vs `file`
- Workspace: `poc-report.md`, `minimal-profile-poc.md`, `profile-assessment.md`, `disk-uefi-report.md`, `capability-matrix.md`, `blockers.md`, `guest/images/microvm/README.md`, `src/backends/openvmm.rs`, `src/backends/openvmm_rpc.rs`
