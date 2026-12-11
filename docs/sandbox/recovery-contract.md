# Read-only VM doctor contract

**Status:** bounded observation only; this is not crash recovery or reconciliation.

`vmcrate doctor --name NAME` inspects one explicitly named VM. It reads the
local metadata, reads that VM's bounded operation journal, and queries only the backend selected by that VM's metadata
(using the configured default for legacy metadata without a `BACKEND` key).
The selected backend adapter may consult its own listing to answer the named
status query; doctor does not discover all VMs or aggregate registries across
backends.
The checked status query has a bounded deadline controlled by
`VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS` (default 30 seconds; valid range 1 to
86400 seconds).

The command reports whether metadata was readable, the resolved backend, the
checked backend status (`running`, `stopped`, `missing`, or `unknown`), a
separate `backend_result`, and an `operation` journal observation. A prepared
record is reported as `unfinished_intent_observed`; it may describe an active
or interrupted command. Valid finalized records, or an absent journal directory,
are reported as `clean`. Clean means no unfinished record was observed; it does
not prove VM convergence or that every mutation path is journaled. Invalid or
unavailable journal data is non-clean and produces a nonzero exit. Success
requires a healthy backend result and a clean journal. Missing backend
entries, unavailable backend binaries/adapters, invalid backend metadata,
unrecognized states, query failures, and timeouts are unhealthy results; a
query failure is never reported as stopped or missing. Output does not include
metadata values, credentials, raw backend output, or journal contents.

The observation is a point-in-time read and does not acquire operation locks.
As with the existing CLI context, starting the command may create the state
and logs directories. Doctor does not discover all VMs, inspect PID ownership,
or change metadata, pins, forwards, journal records, VM state, or processes. It
does not repair partial operations or mark records interrupted based on process
state. Unknown resources must be preserved until ownership can be established.
See the [journal contract](journal-contract.md) for record semantics and limits.

Tests use fake backend executables and verify command semantics only. They do
not establish behavior on a live hypervisor.
