# vmcrate ↔ vmicro CLI / exit-code contract (pointer copy)

**Adopted 2026-12-12.** This is the short in-repo copy of the vmcrate↔vmicro
contract (task M1.1/M1.3 of `docs/plan/micro-runner-backlog.md`). The
**authoritative copy lives in the vmicro repository**
(`~/Dev/Infra/vmicro/docs/contract.md`) — when the two disagree, that file
wins and this one must be re-synced. Operation verbs remain fail-closed
placeholders in vmicro until implemented.

## Consuming pattern (ADR-0001 external-pinned-binary house pattern)

- vmcrate does **not** depend on vmicro as a Rust crate. It consumes a pinned
  external `vmicro` binary through a thin `src/backends/micro.rs` adapter
  that shells out per operation (`run_bounded` / `run_bounded_input`).
- vmcrate pins the binary by checksum via the `MICRO_BIN` config key (env:
  `VMCRATE_MICRO_BIN`, default `vmicro`). A missing binary or an unexpected
  exit code fails closed.
- All session policy (run tokens, secret providers, wall-clock run budget,
  egress gating) stays host-side in vmcrate; vmicro never receives or proxies
  credentials.

## The six verbs

Command shape: `vmicro <verb> [args]`. Human-readable diagnostics go to
stderr; machine-readable results go to stdout. `-h/--help` and `-V/--version`
exist on the top level and per verb.

| Verb | Effect | Stdout (draft) |
|---|---|---|
| `spawn` | Boot a microVM from a JSON spec on stdin (image, resources, vsock socket and optional overlay) | VM id + control socket path (one line) |
| `exec` | Run one command in the guest over the serial control channel (protocol v1 EXEC; v2 adds a per-exec deadline) | guest stdout as raw bytes; guest stderr goes to vmicro's stderr |
| `copy-in` | Copy files/dirs host → guest in chunks of at most 6 MiB per frame; guest reassembles | copied paths (one per line) |
| `export-diff` | Stream the guest filesystem diff as chunks of at most 6 MiB per frame | archive as raw bytes |
| `stop` | Stop the VM and release its state dir (idempotent: stop on a stopped VM succeeds) | nothing |
| `status` | Report VM state (`booting`/`running`/`stopped`/`failed`) + socket path | one-line state + socket path |

`status` on an unknown instance fails; the other verbs are idempotent where
the semantics allow it. Instance addressing for `spawn` comes from the JSON
spec on stdin; `spawn` takes no command-line arguments. The other verbs use
`--name <vm>`. vmcrate sets `VMICRO_STATE_DIR` to `$STATE_DIR/micro`, so
vmicro's registry record is `$VMICRO_STATE_DIR/<name>/instance.json`.

### vmcrate `exec` and `cp` routing

For a Micro instance, `vmcrate exec <vm> -- <argv...>` invokes the configured
vmicro binary as `vmicro exec --name <vm> -- <argv...>`, with
`VMICRO_STATE_DIR` set to `$STATE_DIR/micro`. The VM must be running. Stdin,
stdout, and stderr are inherited by vmicro, and vmcrate returns its exit code
unchanged. The current exec CLI has no timeout option, so vmcrate does not add
`--timeout-ms`.

Micro `vmcrate cp` supports host-to-guest copy only. It invokes
`vmicro copy-in --name <vm> --src <host-path> --dst /workspace`; vmicro places
the input at `/workspace/<basename>`. The guest-side cp spec must be exactly
`/workspace` or a bare filename (which means `/workspace/<filename>`).
Other guest paths and guest-to-host copies fail closed with guidance to use
`vmicro export-diff`. Other backends keep their existing SSH/IP-based exec
and scp behavior. Secrets remain unavailable over this route.

## Exit codes

For `exec`, vmicro returns the guest command's exit code when it is in
`0..=125`. Codes `126..=130` are reserved for transport/tool errors:

| Code | Meaning |
|---|---|
| `126` | Frame/protocol violation |
| `127` | Dial/connect failure |
| `128` | Deadline timeout |
| `129` | Unknown instance |
| `130` | Cancelled |

Other verbs use `0` for success and fail-closed nonzero errors. Until
implemented, verbs exit `2`; clap usage errors also exit `2`. The adapter
maps every reserved code to a named error string (never a bare exit status).

## Data and versioning decisions

- Spawn specs are **JSON on stdin, never argv**, so secrets and parameters do
  not appear in process listings.
- `spawn` accepts these fields: required `name`; either optional `image` (a
  directory) or the `kernel` plus `rootfs` pair; optional `initrd` and
  `overlay`; required positive `cpu` and `memory_mb`; required
  `vsock_socket`; and optional `vsock_port_id` (default `1024`). `overlay`
  defaults to absent. An image
  directory contains `vmlinux` and `rootfs.ext4`. vmcrate supplies `image`,
  `overlay`, and `vsock_port_id: 1024`; it does not send `kernel` or `rootfs`.
- Machine-readable payloads are raw bytes with explicit length framing;
  vmicro does not require UTF-8.
- `copy-in` and `export-diff` use chunked streams, with each frame at most
  6 MiB; the guest reassembles chunks.
- `vmicro --version` prints `vmicro <semver> sha256-<hex>`, where the digest
  is SHA-256 of the running vmicro binary. Consumers pin both values.

## Socket layout (draft)

One control socket per VM, created by `spawn`:

    $MICRO_STATE/micro/<vm-id>/rpc.sock

The socket speaks the vmcrate serial control protocol v1 (see
`docs/protocol.md`); one request per connection; the host bounds every
exchange. The vmcrate adapter passes its own per-VM path
(`$STATE_DIR/micro/<vm>/rpc.sock`) as `vsock_socket` inside the spawn spec so
the socket lands inside the registry dir vmcrate already manages. The
optional overlay path is `$STATE_DIR/micro/<vm>/overlay.img`; the default
vsock port id is `1024`.

## Non-goals

- No daemon/supervisor in v1: one `vmicro` invocation per operation;
  `spawn` + `stop` bracket the VM lifetime. A long-lived daemon is a possible
  v2 change and would be a contract break requiring a new review.
- No credential plumbing, no guest networking guarantees (the v1 microVM
  path is NIC-less; the serial channel is the only guest path).
