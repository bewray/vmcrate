# Lifecycle operation journal contract

The operation journal is a private, bounded history of selected CLI command
dispatches. It is not a VM state database, a lock, a process registry, or a
reconciliation mechanism.

## Scope and ordering

The dispatcher records named `create`, `start`, `stop`, `restart`, and `rm`
commands. Compose's internal lifecycle helpers and other mutation commands are
outside this initial scope, so an absent record does not mean no operation was
attempted.

For a command with an operation lock, the dispatcher first acquires the
admission and per-VM locks. It then writes a `prepared` record before dispatching
the command. If the journal cannot be written, dispatch does not begin. A
process interruption can leave a `prepared` record. No automatic process-death
inference or cleanup is performed.

## Storage and schema

Records are stored under `<state-dir>/operation-journal/<vm>/<operation-id>.toml`.
The directories use mode `0700` and record files use mode `0600` on Unix. Each
record is finalized by an atomic replacement. Historical records are retained;
the program does not prune them. Each VM history is bounded to 1024 records and
each record to 16 KiB when read. Exceeding either limit is reported as invalid
journal data; records are never silently skipped or deleted.

Format version 1 contains only:

| Field | Meaning |
|---|---|
| `format_version` | Integer schema version (`1`). |
| `op_id` | Opaque operation identifier, also used as the filename stem. |
| `created_unix_ns` | Creation time as a decimal Unix nanosecond string. |
| `action` | One of `create`, `start`, `stop`, `restart`, or `rm`. |
| `vm` | Canonical VM name. |
| `backend` | Canonical backend identifier. |
| `result` | `prepared`, `returned_success`, `returned_nonzero`, or `returned_error`. |
| `exit_code` | Present only for a returned integer code; zero for `returned_success`, nonzero for `returned_nonzero`. |

The journal does not store command arguments, configuration, credentials,
backend output, process IDs, or error text. A finalization failure is reported to
the caller; it does not attempt to undo VM side effects.

## Interpretation

`returned_success` means only that the command returned code zero. For example,
`rm` confirmation cancellation also returns zero, so this entry does not claim
that a VM was removed. `returned_nonzero` and `returned_error` do not prove that
no side effects occurred. A `prepared` record means the command did not reach a
recorded return state; it does not prove that the command is still running or
that any particular VM state is safe to repair.

The read-only doctor observation is intentionally conservative:

- no journal directory or only valid finalized records: no unfinished record
  was observed;
- a valid `prepared` record: an unfinished record was observed;
- malformed, unsupported, or over-limit data: invalid journal data;
- filesystem access failure: journal unavailable.

No observation proves VM convergence. Doctor must not remove or rewrite
journal records and must not infer PID ownership, guest health, or safe repair
from them. See [execution status](execution-status.md) for the broader recovery
limits.
