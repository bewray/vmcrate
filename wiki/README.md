# vmcrate wiki

This repository wiki is organized around user tasks and implementation facts.
Keep command examples executable against the current CLI. When describing a backend capability, distinguish the host platform from guest OS support.

## Pages

- [Overview and platform matrix](overview.md)
- [Install and first sandbox](getting-started.md)
- [CLI reference](cli.md)
- [Mounts and data safety](mounts-and-security.md)
- [Secrets and OAuth](secrets-and-oauth.md)
- [Multi-VM projects](compose.md)
- [Sandboxfile images](sandboxfile.md)
- [Networking between guests](networking.md)
- [Configuration and troubleshooting](configuration-and-troubleshooting.md)
- [Testing and user-case coverage](testing.md)
- [Architecture and backends](architecture.md)

## Evidence policy

Treat `src/cli.rs`, `src/commands/`, `src/api.rs`, `src/backends/`, and tests as the source of truth. `USER_CASES.md` records end-user workflows and dates for live verification. A mocked test is not evidence of a real hypervisor run. Mark platform-specific checks and known unverified paths explicitly.
