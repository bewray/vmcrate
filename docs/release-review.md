# Release review: 0.1.0

Review date: 2026-12-11. Scope: the uncommitted working tree on
`feature/platform-layer-ci` after the security, concurrency, backend and CLI
review. The maintainer integrated the reviewed patches and ran the final
validation. Existing workspace changes were preserved.

## Findings resolved

| Priority | Location | Finding and resolution |
| --- | --- | --- |
| P0 | `src/workspace.rs` | `restore_deleted_at` was called with two arguments instead of three, breaking the build; the missing `AsRawFd`/`FromRawFd` imports were also restored. |
| P2 | `src/workspace.rs` | Baseline and task trees are now scanned with the same symlink policy; the symlink-change guard still refuses every change before the first host write. |
| P2 | `src/sandbox_broker.rs` | A blocking `SyncSender::send` could stall the whole single-threaded bridge pump; guest frames now use a bounded `try_send` and fail only the saturated stream. |
| P2 | `src/fsx.rs` | State/secret/OAuth writes now use unique temp files with `O_NOFOLLOW`, fsync the file and the parent directory, and clean up on failure. |
| P2 | `src/operation_journal.rs` | Finalization temp names are derived from the record id (no cross-process collision), orphaned `.tmp-*` files are ignored on read, and old records are pruned before the read-time cap. |
| P2 | `src/backends/*` | `list`/`exists` report backend failures instead of an empty registry; queries and mutations are bounded; the host-OS capability gate applies to `create`, `start` and `pull`. |
| P2 | `src/lib.rs`, `src/backends/mod.rs` | Backend implementations and the HAL trait are crate-internal again, matching the documented layering. |
| P2 | `src/i18n.rs`, `src/commands/mount.rs` | Hints refer to the existing `vmcrate start`, not the removed `up`. |
| P3 | `src/guest_transport.rs` | Deadlines use checked arithmetic; stderr drain is capped and honours cancellation; exec readers start before stdin is written. |
| P3 | `src/oauth.rs` | Token responses are parsed structurally; the exchange `curl` ignores `~/.curlrc` and proxy/CA overrides; wait deadlines are checked. |
| P3 | `src/commands/*` | The latent second hidden-worker entry was removed; `compose` no longer `expect`s on a thread join; `run` prints the phase spelling; `info`/`ps` keep error causes. |
| P3 | `wiki/cli.md` | The reference table lists `pull`, `run`, `attach`, `doctor`, `provider` and `policy`. |
| P3 | `src/commands/events.rs`, `src/logging.rs` | Structured guest/egress events with a searchable `vmcrate events` command; the runtime worker now writes them too. |
| P3 | `src/commands/tui.rs` | Interactive `vmcrate tui` dashboard over VMs and events, with a clean terminal guard. |
| P3 | `tests/escape.rs` | Penetration suite: name traversal, `.conf` newline injection, mount-alias traversal, guest-path non-resolution. |
| P3 | `src/commands/oauth.rs` | `oauth list` shows refresh availability; `logout` warns when the provider has no revocation endpoint. |
| P2 | `src/commands/start.rs` | Linux guests never received Tart's virtio-fs share; `start` now mounts the `com.apple.virtio-fs.automount` tag at `/mnt/shared` and warns with the manual command on failure. |
| P2 | `src/ctx.rs` | Exact compose-prefixed names were re-prefixed, breaking `net pair`; an existing exact metadata file now wins. |
| P2 | `src/security.rs` | The whole state directory is now a mount hard-deny (not only `secrets/`/`oauth/`), with component-boundary matching. |
| P2 | `src/state.rs`, `src/sshconfig.rs` | `SSH_USER` is validated at the conf-read boundary and in the generated SSH config, closing OpenSSH option injection from stale metadata. |
| P2 | `src/compose.rs` | Compose `settings.prefix` is validated, closing path traversal in `compose down/stop/logs`. |
| P2 | `src/commands/start.rs`, `src/sanitize.rs` | Mount aliases from `.mounts` are revalidated at start/sync; rsync gets an option terminator. |
| P2 | `src/network_policy.rs`, `src/logging.rs` | Egress events are written per decision (not per 10 ms re-check), the stream is rotated/capped, and reads are bounded. |
| P3 | `src/api.rs`, `src/secrets.rs` | Backend IPs are parsed as `IpAddr`; redaction replaces longer secrets first; policy persist failures roll back in memory. |
| P3 | `src/state.rs`, `src/logging.rs`, `src/backends/tart.rs`, `src/provision.rs` | State/log dirs are `0700`; VM console and provision logs are `0600`. |
| P3 | `src/commands/logs.rs`, `src/commands/tui.rs`, `src/ui.rs` | Guest-controlled log text is stripped of terminal control characters. |
| P3 | `USER_CASES.md`, `README.md`, `wiki/*` | Executable user cases, guest mount paths, monitoring, install verification, and corrected OAuth/compose guidance. |

## Final validation

Host: macOS ARM64 (Apple M3 Max), macOS 27.0, repository-pinned toolchain.

- `cargo fmt --all -- --check`: passed.
- `cargo clippy --all-targets --locked -- -D warnings`: passed.
- `cargo test --locked`: 403 tests passed (library, CLI, and the remaining
  suites, including the new escape suite). The three Linux-only Vetu scenarios are compiled out on
  macOS and run in the Linux CI job.
- Live beta-gate run on Tart 2.42.0: default-deny egress and guest-root bypass
  proven; the broker's live end-to-end grant/revocation proof remains open. See
  [the network gate report](sandbox/beta-network-gate.md).

## Remaining release limits

The broker has deterministic host-side integration tests for grants, expiry and
revocation, but no live end-to-end broker run inside a Tart guest. The
guest-agent command channel still needs its licensing/provenance review before
distribution. No live Vetu, Docker-forwarding or OAuth-provider validation was
performed; OpenVMM was removed. The separate `vmicro` project owns microVM
runtime and is consumed as a pinned binary. The packaged binary would come from this
reviewed working tree, not a clean tagged revision.

No commit, tag, push, package registry upload or GitHub release was created.
