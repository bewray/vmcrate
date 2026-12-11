# OpenVMM migration validation log

Date: 2026-12-10. This is a source/CLI compatibility baseline only; no OpenVMM integration or real VM benchmark is present in the inspected tree.

## Host

- `uname -a`: Darwin 27.0, arm64 (`RELEASE_ARM64_T6031`).
- `sysctl -n machdep.cpu.brand_string`: Apple M3 Max.
- `sysctl -n hw.ncpu hw.physicalcpu hw.logicalcpu`: 14 / 14 / 14.
- `sysctl -n hw.memsize`: 38654705664 bytes (36 GiB).
- `df -h .`: 819 GiB available at inspection time; volatile.

## Command

`cargo test --test cli`

Run with full output captured at `/tmp/tartctl-openvmm-cli-baseline.log` via `tee` and `pipefail`. Result: **passed** — 87 passed, 0 failed, 0 ignored; finished in 2.37s. This is a CLI integration baseline and does not validate a hypervisor or OpenVMM.

## VM validation and benchmarks

Not run. No OpenVMM VM start, Tart comparison, guest workload, or resource benchmark was performed. See [benchmarks.md](benchmarks.md) for the proposed capacity-safe matrix and metric definitions. Do not represent this CLI run as VM, security-boundary, or performance evidence.
