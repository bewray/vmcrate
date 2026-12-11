# Backend implementation report

## Selection and routing

- `vmcrate init --backend tart|vetu|microvm|micro-vm` checks the chosen executable and writes the canonical backend (`tart` or `vetu`) to `~/.config/vmcrate/config.toml`.
- `vmcrate create NAME --backend ...` selects a backend for that VM. Its canonical backend is stored in `NAME.conf`; subsequent named lifecycle, state, start and run-mode operations route from that field. Metadata created before this field existed falls back to the configured default.
- Corrupt/unreadable VM metadata fails closed during backend resolution. Cloning a local VM as an image across different backends is rejected; no implicit image transfer is attempted.
- `vmcrate ps` combines the registries of installed Tart and Vetu adapters, after checking the configured default backend. `BACKEND` remains the default for image pulls and new VMs.

## Backend and command matrix

| Backend | Host and guest | Lifecycle and guest access | Backend-specific limits |
| --- | --- | --- | --- |
| `tart` | macOS host; macOS or Linux guest; adapter host gate also admits Linux | create, start/stop/restart/remove, status/IP, SSH/exec/key install, copy, secrets and provisioning | GUI on supported macOS hosts; host mounts and Linux Rosetta are Tart-only; managed peer networking is supported by vmcrate's Tart workflow; Linux/Tart is not live-verified |
| `vetu` | Linux host; Linux guest | create, start/stop/restart/remove, status/IP, SSH/exec/key install, copy, secrets and provisioning | headless; vmcrate rejects host mounts, Rosetta and managed peer networking; Vetu's default NAT is host-local |
| `avf` (`apple`) and `qemu` | reserved | rejected during backend selection | no implementation is advertised |

`init --backend` persists the default. `create --backend` overrides it for one VM. Compose services accept an optional `backend` field and preflight each service before mutation. Linux passes both the Tart and Vetu adapter host checks, so the Linux CI workflow is configured to test that route with shims; no live mixed-backend VM project was run. Existing VMs retain the backend in their `.conf` metadata even when the process default changes. Managed Compose links require both endpoints to use Tart and are checked before any VM mutation.

`microvm`, `micro-vm`, and `microsandbox` still parse as legacy aliases for Vetu. A separate microVM runtime was evaluated but is not integrated as a supported backend. Do not document the aliases as a delivered microVM runtime.

## Docker Sandbox forwarding

There is no Docker Sandboxes backend or port-forwarding integration in this iteration. Docker's current `sbx port publish NAME HOST:SANDBOX` command publishes ports for an `sbx`-managed sandbox. Tart and Vetu VMs are managed by their own hypervisor CLIs and do not have an `sbx` sandbox identity; issuing that command for a vmcrate VM would be incorrect. A future adapter would need a supported way to create/attach an `sbx` sandbox and then persist its identity and port mappings.

## Source contracts checked

- Vetu describes itself as Cloud Hypervisor-backed virtualization on Linux and documents `vetu clone`, `vetu run`, `vetu ip`, default NAT and optional bridge/host networking in its [upstream README](https://github.com/openai/vetu).
- Docker documents isolated sandboxes and `sbx port publish` in [Sandbox usage: Publish ports](https://docs.docker.com/ai/sandboxes/usage/#publish-ports). The command applies to sandboxes created and managed by `sbx`.

## Checks

- `cargo check --all-targets --locked`
- Compose unit tests (11) and Compose CLI tests (18)
- Added coverage for per-VM backend persistence/routing, Compose service backend parsing/preflight, mixed-link rejection, and `init --backend` persistence.

## Remaining limitations

- A limited macOS/Tart Ubuntu clone/start/IP/stop/delete smoke passed; SSH key installation and broader integrations were not live-tested. Linux/Tart and Linux/Vetu host behavior remain unverified; mocked tests do not establish it.
- Docker Sandbox forwarding is documented above but not wired into vmcrate.
- `microvm`, `micro-vm`, and `microsandbox` are aliases for Vetu in the current parser; a separate microVM runtime was evaluated but not integrated.
