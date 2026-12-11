# Host Docker socket forwarding

Checked 2026-12-10. Docker access is an explicit per-VM opt-in (`docker enable`); the default is disabled. Linux guests only are supported. vmcrate resolves the active Docker context with `docker context inspect` and accepts a local Unix endpoint whose path ends in `docker.sock`. TCP endpoints and other socket names fail closed.

When an opted-in VM starts and its pinned SSH key works, vmcrate runs a persistent OpenSSH `-R` StreamLocal forward from `/tmp/vmcrate-docker.sock` in the guest to the selected host socket. The guest client uses `DOCKER_HOST=unix:///tmp/vmcrate-docker.sock`. OpenSSH `ExitOnForwardFailure` is enabled and socket permissions are restricted with `StreamLocalBindMask=0177`. A per-VM mode-0600 record tracks the PID, exact reverse-forward specification, and guest endpoint. Stop verifies the PID still runs `ssh` with that exact socket mapping and endpoint before signaling it; removal terminates it, and restart asks OpenSSH to unlink any stale guest socket.

The setting is stored as `DOCKER_ACCESS=yes/no` in the VM metadata and surfaced by `info`. Disable terminates the forward and removes the guest socket over SSH when the VM is reachable. If the SSH key is not available at start, the VM still starts and emits a warning; the forward can be enabled again after installing the key.

## Security boundary

The SSH tunnel protects transport and authenticates the guest host key. It does not make Docker daemon access safe: Docker documents that control of its daemon grants authority equivalent to root on the daemon host. Any process able to use the guest socket can control host containers and may obtain host file access through containers. This feature must be enabled only for trusted workloads. It does not provide per-container or per-API authorization. Only the selected local Unix Docker context socket is eligible; vmcrate does not expose a TCP listener.

Docker Sandboxes informed the explicit opt-in and lifecycle boundary. Docker describes Sandboxes as microVMs using a private Docker daemon; this host socket forwarding is a separate privileged mode and does not provide that private-engine boundary. vmcrate does not attach to `sbx`, use `sbx port publish`, or claim Docker Sandbox isolation. References: [Docker Sandboxes vs. containers](https://www.docker.com/products/docker-sandboxes/vs-containers/), [Docker Protect the Docker daemon socket](https://docs.docker.com/engine/security/protect-access/), [Docker Desktop settings](https://docs.docker.com/desktop/settings-and-maintenance/settings/), [OpenSSH `ssh_config(5)`](https://man.openbsd.org/ssh_config.5), and [OpenSSH `sshd_config(5)`](https://man.openbsd.org/sshd_config.5).

## Validation limits

Regression tests cover default-off behavior, rejection of macOS guests, endpoint validation, fail-closed metadata, and PID/process matching. The local environment has Tart 2.42.0 on macOS arm64 but no Docker CLI/daemon, so no real Docker socket or guest `StreamLocalForward` run was performed. The guest SSH server must permit remote StreamLocal forwarding; the OpenSSH server default permits it, but guest images can override that setting. Lifecycle and transport behavior remain unverified against a live Linux guest.
