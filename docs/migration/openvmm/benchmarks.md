# OpenVMM benchmark plan and baseline

## Host and evidence

Machine inspected 2026-12-10: macOS 27.0, Darwin arm64, Apple M3 Max, 14 logical/physical CPUs reported by `sysctl`, 36 GiB installed RAM (`hw.memsize`). `df -h .` reported 819 GiB available on the workspace volume at inspection time; this is transient host free space, not a benchmark allocation or VM capacity promise.

No OpenVMM VM or comparable Tart VM benchmark has been run for this migration. The requested baseline `cargo test --test cli` passed (87/87); this is not a VM measurement. Full output: `/tmp/tartctl-openvmm-cli-baseline.log`. Do not infer throughput, boot time, resident memory, disk usage, or capacity from the host inventory or CLI tests. Legacy source audit confirms OpenVMM is not integrated. First benchmark target should be macOS arm64 only; Linux x64/arm64 and Windows x64/arm64 require their own host/backend results.

## Reproducible matrix

Use the same pinned guest image digest, firmware, VMM build/configuration, host power mode, storage volume, and benchmark command for OpenVMM and Tart. Randomize run order; collect at least 3 successful repetitions per cell after one documented warm-up. Record failed starts and skips, never silently discard them.

| Dimension | Values |
| --- | --- |
| vCPU per guest | 1, 2, 4 |
| Guest RAM | 256, 512, 1024, 2048, 4096 MiB |
| Concurrent guests | 1, 2, 4, 8 |
| Workload | idle boot/readiness; fixed CPU workload; fixed file I/O; fixed network workload only when network policy is identical |
| Backend | OpenVMM, Tart; same guest image/version where the format and boot path permit, with any unavoidable differences called out |

This is a 60-cell resource/concurrency grid per backend before repetitions/workloads. Run sequentially and stop on resource pressure; do not launch the whole grid at once.

### Capacity-safe execution

Before each cell, check free host memory and disk; start the next guest only when projected guest RAM plus measured per-VM overhead leaves at least 25% host RAM free and the run's declared disk budget fits with 20% workspace-volume headroom. Set a documented per-run disk cap and concurrent-VM cap. Skip, with reason and observed free resources, if either condition fails. Stop the run if memory pressure/swap growth, host instability, thermal throttling, or disk headroom threshold is reached. Do not count a capacity skip as a performance failure.

### Measurements and caveats

For each VM and the host, record wall-clock boot-to-guest-readiness, shutdown time, CPU utilization/time, peak and steady-state RSS, host memory pressure/swap, guest-assigned RAM, overlay/differencing disk logical size and allocated host blocks, disk I/O, and workload throughput/latency. Separate guest-configured RAM from VMM RSS: RSS is not guest allocation and may omit shared/compressed/backed memory. Report overlay logical size and allocated blocks separately; sparse files and copy-on-write mean either alone can mislead. State whether image cache and host caches were warm, and whether the guest was idle or loaded. Never compare unlike networking, display, sharing, firmware, or readiness probes as equivalent.
