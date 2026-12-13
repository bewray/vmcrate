# CLI reference

Run `vmcrate --help` and `vmcrate COMMAND --help` for flags available in the installed version.

| Command | Purpose |
|---|---|
| `init` | Check the selected backend and create the sandbox SSH identity. |
| `sandboxes [--json]` | List capability-aware sandbox profiles and host availability. |
| `pull [IMAGE]` | Download a base image into the local cache in advance. |
| `create NAME [--gui]` (alias `new`) | Clone a guest image and optionally add mounts/resources; `--gui` saves a window preference for later starts. |
| `start NAME [--gui\|--headless]` | Start a VM using its saved GUI preference, or override it for this start, and wait for an IP. |
| `run --agent AGENT --workspace PATH --name NAME` | Start an isolated Codex/OpenCode agent session in a private guest workspace. |
| `run --agent AGENT --workspace PATH --name NAME --plan [--json]` | Resolve and display the run configuration without creating state or starting a VM. |
| `runs list [--json] [--all]` | List persisted agent runs; `--all` includes archived records. |
| `runs inspect NAME [--json]` | Inspect one redacted persisted run record. |
| `runs export NAME --out FILE [--force]` | Write a redacted record with mode 0600; existing files require `--force`. |
| `runs archive NAME` | Archive a stopped or failed record. |
| `runs delete NAME [--force]` | Delete only a record; a VM must be absent unless `--force` is used. |
| `kits list [--json]` / `kits show NAME [--json]` | Inspect the built-in versioned agent kits. |
| `run --kit NAME --workspace PATH --name NAME` | Start a run using a built-in kit's agent and bundled profile. |
| `attach NAME` | Attach to a live, vmcrate-owned agent session. |
| `keyinstall NAME` | Add the host public key to the guest. |
| `ssh NAME` / `exec NAME COMMAND...` | Interactive login or remote command. |
| `ip NAME`, `ps`, `info NAME`, `logs NAME` | Inspect guests and logs. |
| `events [--vm NAME] [--kind KIND] [--grep TEXT] [--since 15m] [--json]` | Search the structured guest/egress event stream. |
| `tui [--refresh SECONDS] [--vm NAME] [--no-color]` | Interactive dashboard over VMs, events and per-VM logs (`Enter` opens the log, `a` returns). |
| `doctor --name NAME` | Run bounded, read-only backend and operation-journal checks for one VM. |
| `stop NAME`, `restart NAME`, `rm NAME [-f]` | Manage VM lifecycle. |
| `mount NAME add|list|remove` / `sync NAME` | Manage mounts and refresh sanitized copies. |
| `secret NAME set|setf|list|rm|push|wipe` | Store and deliver secrets. Note the VM name comes before the action. |
| `oauth NAME login|list|push|logout|wipe` | Host-side OAuth authorization and access-token delivery. |
| `provider set|list|rm` | Configure host-side provider credentials without sending keys to the guest. |
| `policy allow|revoke NAME ...` | Manage explicit host-mediated egress grants for an owned agent run. |
| `docker enable|disable NAME` | Opt a Linux guest into an SSH-forwarded host Docker socket (`enable` grants host-daemon authority). |
| `provision NAME --script PATH...` | Run idempotent guest setup scripts. |
| `compose config|pull|up|stop|restart|down|exec|logs|net` | Operate a project file. |
| `build [-f Sandboxfile.yaml]` | Build a reusable stopped VM image. |
| `net pair|unpair VM_A VM_B` | Configure guest SSH trust. |
| `cp SOURCE DEST` | Copy files between host and guest (`VM:path` syntax). |
| `os list` | Show guest OS images and capabilities for the selected backend. |

Names receive `vm_name_prefix` (default `sandbox-`) unless the calling workflow uses exact project/image names. Check the command's output for the full VM name.

## VM creation resources

`vmcrate create NAME` accepts `--cpu N`, `--memory MIB` and `--disk GB`. All values must be positive integers. Flags override global defaults from `~/.config/vmcrate/config.toml` (`default_cpu`, `default_memory_mb`, `default_disk_gb`), whose built-in defaults are 4 vCPUs, 4096 MiB and 60 GB. `--os` overrides `default_os`; `--image` overrides the per-OS image configured under `[image]`. Config values can also be set through matching `VMCRATE_DEFAULT_*` environment variables.

Use `vmcrate sandboxes` to inspect named profiles. `create --sandbox NAME` selects the profile's backend, guest OS and configured per-OS image; it cannot be combined with `--backend` or `--os`.

```bash
vmcrate create worker --os linux --cpu 8 --memory 8192 --disk 120
```
### Agent policy

`vmcrate run --policy FILE` loads a schema-version-1 JSON action policy before run side effects. The current run path accepts `http` and `network` rules only; it checks that the selected provider's `POST /v1/responses` host/path is allowed before creating the VM. Network grants remain controlled by `vmcrate policy`. File, command, and MCP rules are declared-only and cause the run to fail. See [Agent action policy](../docs/sandbox/agent-policy.md) for the schema, precedence, and enforcement limits.

### Built-in skills

`vmcrate skills list [--json]` lists the bundled instruction skills; `vmcrate skills show NAME [--json]` shows one entry. Attach distinct skills to a run with repeatable `--skill NAME` (up to eight). `run --plan` includes skill IDs, versions, and tree hashes. Skills are local built-ins with no external fetch. See [Built-in skills](../docs/sandbox/skills.md) for validation, hashing, and trust limits.
