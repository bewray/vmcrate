# Mounts and data safety

## Mount syntax

```bash
vmcrate mount dev add --path ~/Dev/app:work --path ~/Dev/spec:spec:ro
vmcrate mount dev list
vmcrate mount dev remove --alias spec
```

Mount flags include `ro`, `sanitize`, and the explicitly audited `force` override for secret-policy findings. Mounts are applied on start; restart after changing them.

## Sanitized mounts

`sanitize` builds a copy under `$STATE_DIR/sync/<vm>/<alias>` and shares that copy read-only. Secret patterns are excluded from the copied tree. Changes in the guest do not flow back to the source. `vmcrate sync NAME` refreshes copies.

## Fail-closed checks

- Canonical paths must be beneath `allowed_mount_roots`.
- System zones and the vmcrate secret store are never mountable.
- Secret patterns in ordinary mounts follow `secret_policy = deny|warn`; force is audited.
- VM names, aliases, and SSH users are validated before reaching host paths or guest commands.
- Security decisions are recorded in `$STATE_DIR/logs/audit.log`.
- SSH host keys are pinned per VM name in `$STATE_DIR/ssh_known_hosts`; key changes are rejected and `vmcrate rm` removes the entry. First use is TOFU (`accept-new`): the first key received is trusted, so use a trusted host network.

Do not put credentials in `.env` values interpolated into compose: `compose config` prints the effective configuration. Use the secret or OAuth commands.
