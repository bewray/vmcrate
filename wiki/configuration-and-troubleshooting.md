# Configuration and troubleshooting

Configuration precedence is defaults → `~/.config/vmcrate/config.toml` → `VMCRATE_*` environment variables.

```toml
# Optional: macOS defaults to tart; Linux defaults to vetu.
# backend = "tart"
locale = "en"
vm_name_prefix = "sandbox-"
# Optional: defaults to macos on Tart and linux on vetu.
# default_os = "macos"
default_cpu = 4
default_memory_mb = 4096
default_disk_gb = 60
allowed_mount_roots = ["/Users/me/Dev"]
secret_policy = "deny"
ip_wait_seconds = 180

[image]
macos = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
linux = "ghcr.io/cirruslabs/ubuntu:latest"
```

`VMCRATE_SSH_READY_TIMEOUT_SECONDS` controls how long password-based SSH readiness waits (default 180 seconds); a value of `0` disables the probe and is intended for fake-backend tests.

`default_cpu`, `default_memory_mb` and `default_disk_gb` configure new VMs globally (built-in defaults: 4 vCPUs, 4096 MiB, 60 GB). The backend defaults to Tart on macOS and vetu on Linux; `default_os` defaults to macOS for Tart and Linux for vetu. The `[image]` table selects a base image per guest OS. Configuration precedence is built-in defaults → this TOML file → `VMCRATE_*` environment variables → explicit `vmcrate create` flags. For example, `vmcrate create worker --os linux --cpu 8 --memory 8192 --disk 120` overrides the OS and resource defaults for that VM. CPU, memory and disk values must be positive integers; memory is in MiB and disk is in GB. Compose services can override the backend with `backend: tart` or `backend: vetu` and set `cpu`, `memory_mb` and `disk_gb` individually; omitted fields inherit global values.

The legacy backend names `microvm`, `micro-vm` and `microsandbox` currently resolve to Vetu; they do not select a separate microVM runtime. Existing `BACKEND=vetu` metadata remains canonical. A separate microVM SDK was evaluated but is not integrated as a supported backend. `apple` aliases reserved `avf`; `qwen` is not recognized.

Tart and vetu can grow cloned disks but cannot shrink them. If the requested size is below the base image's disk size, vmcrate warns and the guest retains the base disk size.
CPU and memory are applied at every `start`; disk sizing is requested immediately after cloning.

Useful diagnostics:

- `vmcrate -v COMMAND` enables debug output; `-vv` enables trace.
- `RUST_LOG` overrides CLI log verbosity.
- `$STATE_DIR/logs/vmcrate.YYYY-MM-DD.log` contains the application log.
- `$STATE_DIR/logs/VM_NAME.log` contains hypervisor output.
- `$STATE_DIR/logs/audit.log` contains security and lifecycle events.
- `vmcrate info NAME` shows VM state, IP, mounts, secrets, Docker-forward status and provision markers.

If a VM has an IP but SSH is not ready yet, vmcrate waits for port 22 during password-based operations. If that wait expires, inspect the guest image's SSH service, credentials (`SSH_USER`/`SSH_PASSWORD`), and hypervisor log.
