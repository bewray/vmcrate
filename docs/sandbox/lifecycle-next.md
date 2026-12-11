# Bounded lifecycle removal follow-up

This follow-up closes the remaining unbounded backend CLI operations in `rm` and bounds the backend status preflight used by `start`.

## Removal contract

- `VMCRATE_RM_TIMEOUT_SECONDS` sets one positive deadline from 1 through 86400 seconds (default 60). It covers checked initial status, stop request and polling, checked delete, and checked post-delete status.
- Interactive confirmation uses `VMCRATE_CONFIRM_TIMEOUT_SECONDS` (1..3600 seconds; default 60) and a bounded input line while the operation lock is held. The removal deadline begins after the user confirms.
- A successful, strictly parsed backend status that omits a VM with local metadata allows explicit `rm` to clean stale local metadata idempotently. Invalid output, spawn failures, nonzero status, and timeouts remain errors.
- Present VMs must report `running` or `stopped` at rm preflight; transitional and unknown states fail closed. `--force` skips confirmation only.
- PID, metadata, mounts, and SSH host trust are retained until deletion or prior absence is confirmed. A confirmed stop may end the local Docker forwarding process while a subsequent delete fails; this prevents a stale host process from forwarding into a stopped VM.
- Backend-specific checked deletion uses a bounded subprocess. OpenVMM remains disabled and its checked deletion fails closed.

## Start status preflight

`VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS` sets a positive checked-query budget from 1 through 86400 seconds (default 30). `start` uses it before resource updates, mount refresh, or launch.

## Evidence limits

Lifecycle reliability tests use fake backend CLIs. They prove timeout/error cleanup behavior, not behavior against a live hypervisor. OpenWiki generated pages are not edited manually; refresh requires the repository's documented maintenance workflow.
