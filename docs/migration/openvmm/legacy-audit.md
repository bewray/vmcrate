# Legacy runtime audit for OpenVMM migration

Audit baseline: source snapshot from `feature/platform-layer-ci` at `ac098769bfc012da37f47ecacc2d7314972e15ab`, including the uncommitted workspace changes recorded in [archive-restore.md](archive-restore.md). Source and tests are authoritative. No OpenVMM adapter or runtime integration exists in this snapshot.

## Architecture and migration contracts

The executable/package and canonical CLI name are **`vmcrate`** (not `tartctl`). Clap dispatches from `src/cli.rs` to `src/commands/`; command code calls backend-neutral `src/api.rs`, which resolves `BackendKind` and adapter implementations in `src/backends/`. `Config` carries the default backend; VM metadata persists `BACKEND`, and named operations resolve that metadata, falling back to the configured default for legacy VMs. Compose can select a backend per service. Capability and host checks must happen before state or VM mutation.

| Area | Current contract | OpenVMM migration implication |
| --- | --- | --- |
| Host/backend/guest | Tart on macOS or Linux; Vetu on Linux. Tart guests macOS/Linux; Vetu Linux only. AVF/QEMU reserved; Microsandbox enum exists but is not selectable. | Add explicit host+architecture admission, guest matrix and capability gates. OpenVMM is absent; don't conflate it with the Microsandbox stub. |
| Lifecycle/images | Pull, clone/create, detached start, stop/restart/remove, list/logs/info/IP; per-VM backend routing. | Preserve persisted backend identity and fail closed on unreadable/unknown metadata; define image format/import/export compatibility. |
| Guest access | SSH/SCP operations: ssh/exec/keyinstall/cp, provisioning/build, compose. | Preserve SSH readiness/known-host pinning and backend-independent guest operation boundaries. |
| Mounts/security | Host path allowlist and protected zones; `ro`, forced and sanitized copies; Vetu rejects mounts. | Capability rejection before mutations; retain mount policy and secret scanning/sanitization semantics. |
| Network/Docker | Managed peer networking requires Tart endpoints; opt-in Docker socket forwarding grants host-daemon authority. | Distinguish backend network capability; preserve explicit privileged opt-in and cleanup. |
| Secrets/OAuth | Host-side secret and OAuth stores; guest delivery over SSH/SCP; refresh tokens host-only. | Keep host secrets out of VM images/mounts/logs; preserve short-lived guest credentials and revoke/wipe flows. |
| State/config | `~/.vmcrate` (overridable), `.conf`, `.mounts`, `.pid`, logs, SSH keys/known_hosts, sync, provision, secrets, OAuth. `VMCRATE_*` overlays TOML. | Treat state layout and `BACKEND`/`OS` metadata as migration inputs; define compatibility and rollback before conversion. |
| CLI/docs/tests | Command families include init/create/pull/start/stop/restart/rm/ps/logs/info/ip, SSH/exec/cp, mount/sync, net, compose/build/provision, secret/oauth/docker/os. Tests include unit, CLI integration, security and e2e suites. | Keep canonical `vmcrate` surface and localized docs aligned; adapter mocks do not prove hypervisor behavior. |

Tests/docs indicate significant existing Tart/Vetu behavior. They do not establish OpenVMM performance, availability, snapshots, networking, mounts, or live guest compatibility. Those remain verification requirements for an adapter proposal.
