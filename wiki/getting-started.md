# Install and first sandbox

## Requirements

- macOS 13+ on Apple Silicon with Tart 2.x, or a Linux host with vetu.
- `ssh`, `scp` and `expect`; macOS provides these tools. Linux users install them through their distribution. `rsync` is required for sanitized mounts.
- For vetu, follow its Linux host setup for `/dev/kvm` access and required capabilities. vmcrate does not change host permissions or capabilities.
- A guest image compatible with the selected backend.

## Install from source

```bash
scripts/install.sh --user
vmcrate init
```

The installer builds and places the executable in `~/.local/bin`. Ensure that directory is on `PATH`.

## First VM on macOS/Tart

```bash
vmcrate create dev --os macos --mount ~/Dev/myproject:work
vmcrate start dev
vmcrate keyinstall dev
vmcrate exec dev uname -m
vmcrate ssh dev
vmcrate stop dev
vmcrate rm dev -f
```

Set `allowed_mount_roots` in config to include the project directory. The default is `~/Dev`. For a Linux guest use `--os linux`; the configured Linux image is selected by default.

## First VM on Linux/vetu

Linux hosts default to vetu and Linux guests. The selected guest image must be supported by the host architecture and vetu. Vetu does not support host mounts, GUI or Rosetta through vmcrate.

```bash
vmcrate create dev --os linux
vmcrate start dev
vmcrate keyinstall dev
vmcrate exec dev uname -m
vmcrate stop dev
vmcrate rm dev -f
```

## Lifecycle reminders

`start` waits for a DHCP IP. SSH startup can lag behind DHCP, so password SSH operations wait for port 22 before connecting. `keyinstall` is needed once per guest. `exec` and interactive `ssh` then use the sandbox key.

Use `vmcrate ps`, `vmcrate info NAME`, and `vmcrate logs NAME` to inspect state. `rm` deletes a VM and vmcrate metadata; the reusable base image remains in the hypervisor cache.
