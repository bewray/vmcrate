# Operation lock foundation

**Status: implemented foundation with a deliberately partial command gate.** This document describes the current cooperative lock contract; it does not claim that every VM metadata or guest mutation is serialized, nor does it close P1-04.

## Lock contract

- Lock files live under `$STATE_DIR/locks/`. `admission.lock` coordinates command classes; `vm-<validated-vm-name>.lock` coordinates an individual VM. The `vm-` namespace prevents a legal VM named `admission` from colliding with the global lock.
- The lock directory is created with mode `0700` and must remain a real private directory. Lock files are created `0600`, checked for regular-file type and privacy, and persistent. The code does not chmod or change permissions on the pre-existing state directory.
- On macOS/Linux, `std::fs::File::try_lock` and `try_lock_shared` provide kernel-managed cross-process advisory locks. They were stabilized in Rust 1.89; this repository pins 1.100.1. Process exit/descriptor close releases the lock. The lock file remaining on disk is not evidence of a stale owner.
- The API acquires the global admission lock first and then per-VM exclusive locks in sorted, deduplicated order. All acquisitions use one bounded deadline. `VMCRATE_LOCK_TIMEOUT_SECONDS` controls the timeout (default 30 seconds; `0` means make one nonblocking attempt). No PID-based stealing or lock-file unlinking is used.
- `OperationLocks` is a hidden, experimental public module only so integration tests and the binary can share the implementation. It is not a stable user-facing API. Internal command helpers do not acquire locks recursively; top-level dispatch owns admission.

These are advisory locks: only cooperating vmcrate processes honor them. Direct Tart invocations and other tools can still race lifecycle operations. Lock path safety assumes the containing state directory is controlled by the user running vmcrate. The implementation rejects symlink lock directories/files and refuses broad permissions on the lock directory or files, but it does not change or certify ownership/mode of an existing state directory.

## Current top-level gate

| Command class | Admission | Per-VM locks | Reason / limitation |
|---|---|---|---|
| `create`, standalone `build`, `pull` | Exclusive | `create` target when supplied; others none | These can mutate shared backend image state. Coarse global serialization avoids a race with local-image removal/cloning until a narrower write-set contract exists. |
| `start`, `stop`, `restart`, named `rm` | Shared | Target VM | Independent VMs can proceed concurrently; same-VM lifecycle mutations serialize. |
| Compose `up`, `stop`, `restart`, `down`, `pull`; Compose Net `sync` | Exclusive | None | Avoids duplicating compose profile/dependency/prefix/build-tag resolution in dispatch. Exclusive admission drains and excludes participating single-VM operations. Compose `up` may hold the gate through image build, provisioning, and other work; waiters are bounded, the owner duration is not yet bounded. |
| Mount `add`/`remove`, `sync`, Docker enable/disable | Shared | Target VM | Shorter per-VM state/forward operations. |
| `net pair`/`unpair` | Shared | Both VM names, sorted | Two-VM operation uses the same global order. |

`rm` keeps the admission and per-VM locks while waiting for interactive confirmation so another cooperating process cannot replace the same-name VM between confirmation and deletion. The wait on a terminal or pipe is bounded by `VMCRATE_CONFIRM_TIMEOUT_SECONDS` (default 60 seconds, valid range 1–3600); input is capped at 4096 bytes. A timeout fails without deleting the VM, and `rm -f` skips the prompt. Empty EOF, including stdin from `/dev/null`, and any response other than `y`/`Y` preserve the VM; a partial `y`/`Y` at EOF retains the existing affirmative behavior. File-backed stdin is read with the same byte cap. This bounds the lock owner's wait on interactive/pipe input; regular-file reads can still be delayed by the filesystem. The later backend delete/existence verification also has the limits described in the lifecycle contract.

Read-only commands and long-running/interactively controlled commands are not locked: SSH, arbitrary `exec`, key installation, provision, Compose exec, and browser-based OAuth login. `init` (backend config and SSH key writes) and all Secret/OAuth mutations are also deferred. These commands can overlap lifecycle changes; callers must not infer serialization from this foundation. Other unlisted metadata changes are outside the current gate.

## Remaining P1-04 work

The current scope does not yet classify all operations that change host or guest state, nor define whether long SSH workflows should split admission from bounded metadata updates. Add explicit write-set and failure semantics for Secret/OAuth, provisioning, workspace and agent sessions before claiming complete lifecycle isolation. Keep external Tart coordination and crash/reboot reconciliation as separate limits. The planned safe-beta gate remains independent of these cooperative locks.
