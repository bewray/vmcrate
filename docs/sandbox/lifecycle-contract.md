# Lifecycle reliability contract proposal

**Status:** P1 implementation contract in progress; describes the narrow lifecycle guarantees being added. It does not imply live hypervisor validation.

## `start`

- Keep the existing CLI meaning: start a VM and wait for IP, not for an authenticated SSH/toolchain/agent session.
- After reading VM metadata and checking the backend/guest/features/mount policy, query backend status before persistent CPU/RAM updates or sanitized mount refresh.
- A confirmed `running` state returns the existing already-running error without changing resources, sanitized copies, PID, or forwarding state.
- A failed status command, an unexpected/transitional state, or a valid listing that omits the VM is an error before mutation; it must not be collapsed into “not running”. Only a confirmed `stopped` state proceeds to backend launch.
- No `--wait` or agent readiness behavior is introduced here.
- The `start` preflight uses the checked parser with `VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS` (1..86400 seconds; default 30). A hung backend `list` is terminated before start mutates resources or sanitized copies.

## `stop`

- A backend status operation returns either a recognized status, a successfully observed missing entry, or an error. Checked lifecycle parsing rejects empty/malformed list output; command failure is not “stopped”.
- Already `stopped` is idempotent success and may clear the stale vmcrate PID marker. After confirmed stop, lifecycle cleanup terminates only the local forwarding process; it does not run guest SSH cleanup because the VM has already stopped. `docker disable` on a running VM retains its guest-side socket cleanup, and `start_forward` unlinks stale remote sockets when forwarding is enabled again.
- `running` triggers checked backend stop; `stopping` proceeds to bounded polling. Only an observed `stopped` status is success.
- Backend stop nonzero, status query error, missing entry during a stop, unknown state, or timeout returns an error. On these paths preserve PID and VM metadata for diagnosis/reconcile; do not report success or remove runtime forwards.
- `VMCRATE_STOP_TIMEOUT_SECONDS` selects a positive timeout from 1 through 86400 seconds; default is 30. The same remaining deadline is applied to initial status, stop subprocess, and every polling status query. Backend list/stop output is redirected to a private, unique mode-0600 temporary file, bounded to 4 MiB, and removed on return. Timed out CLI children run in an isolated process group that is killed; no pipe reader can block on full output. After confirmed stop, local forward cleanup uses the existing local PID/executable match and does not SSH into the stopped guest; the OS `kill`/`ps` helpers themselves are not deadline-managed.
- `rm` uses `VMCRATE_RM_TIMEOUT_SECONDS` (1..86400 seconds; default 60) as one deadline spanning checked status, stop and polling, bounded delete, and final checked status. It does not clear the vmcrate PID marker until the whole removal is confirmed, though local Docker forwarding is stopped after the guest is confirmed stopped.
- Interactive confirmation is a separately bounded line read controlled by `VMCRATE_CONFIRM_TIMEOUT_SECONDS` (1..3600 seconds; default 60); the rm backend deadline starts after confirmation.
- A successful checked listing that omits a VM with valid local metadata permits idempotent cleanup of stale metadata. For a present VM, only `running` and `stopped` are accepted at rm preflight; transitional or unknown states fail closed. Delete nonzero/timeout, status error/timeout, or final status still showing the VM retains metadata, mounts, PID, and pinned SSH host key. Query errors are never interpreted as absence. `--force` skips only the confirmation prompt.

## Limits and verification

The implementation adds checked API operations while retaining existing best-effort helpers for compatibility with unrelated call sites. The configured process backend continues to be selected from per-VM `BACKEND` metadata where present. Tests use fake Tart/Vetu executables and prove command/state transitions only; they are not live hypervisor evidence. No internal lifecycle lock is added in this package; the separate state/lock owner must establish serialization before concurrent lifecycle operations are claimed safe.
