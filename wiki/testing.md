# Testing and user-case coverage

## Automated tests

```bash
cargo test
VMCRATE_E2E=1 cargo test --test e2e -- --nocapture
```

The default suite uses fake command shims for Tart/vetu/SSH/scp/rsync/expect. The gated E2E test uses real Tart and a cached base image; it creates and destroys a VM in an isolated HOME.

## Regression cases

- SSH readiness tests use a delayed local TCP listener to model DHCP-before-sshd. CLI tests set `VMCRATE_SSH_READY_TIMEOUT_SECONDS=0` because their fake expect process has no real guest listener; the gated Tart E2E uses the default wait.
- CLI tests cover create/start/stop/remove, mounts, secrets, provisioning, compose and the vetu adapter contract.
- Security tests cover path escape, secret scanning, command injection, and secret-value redaction.
- Live verification records must distinguish successful VM commands from mocked tests. See [`USER_CASES.md`](../USER_CASES.md) for the dated Tart runs and known gaps.

Real Linux-host/vetu behavior and two-guest networking still require dedicated live runs on the corresponding environment.
