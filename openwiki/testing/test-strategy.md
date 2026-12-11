---
type: engineering testing guide
title: Testing, Fakes, Security Regression, and E2E
description: Explains vmcrate’s unit and integration boundaries, deterministic fake-tool harness, CLI and security regression coverage, and the gated real-Tart end-to-end cycle. Provides the commands and operational rules for making safe changes.
tags: [testing, security, e2e, cli, tart, rust]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-f317ee207e1653d2033c81a4
    resource: repo://CONTRIBUTING.md
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
  - id: openwiki-source-ed8bf05e307c6278442542c2
    resource: repo://src/lib.rs
  - id: openwiki-source-a39b84444fc0799fa9877689
    resource: repo://tests/cli.rs
  - id: openwiki-source-5c70522e7407c31f9c2fa754
    resource: repo://tests/common/mod.rs
  - id: openwiki-source-59e0799c47acfce6135e8da8
    resource: repo://tests/e2e.rs
  - id: openwiki-source-dbaf3ff383e44ea9d571b364
    resource: repo://tests/security.rs
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# Testing, Fakes, Security Regression, and E2E

vmcrate tests at three complementary boundaries:

1. **Unit tests** live beside the Rust implementation under `src/` and exercise policy, parsing, filesystem, configuration, networking, SSH, sanitization, and state logic without needing a VM. The crate keeps test-only helpers behind `#[cfg(test)]`; `src/testutil.rs` supplies a temporary-directory guard that removes its directory on drop, including during panic unwinding.
2. **CLI integration tests** in `tests/cli.rs` launch the built `vmcrate` binary in an isolated environment. They validate observable commands and persisted state across realistic workflows—create, start, inspect, stop, remove, mounts, secrets, provisioning, compose, and the backend adapter contract—without invoking a real hypervisor.
3. **Dedicated security regressions** in `tests/security.rs` treat the CLI as an attack surface. These tests deliberately attempt sandbox escapes and leakage, rather than merely checking the happy path.
4. **Real-backend E2E** in `tests/e2e.rs` is a separate, opt-in full lifecycle against Tart. It is intentionally slower and host-dependent, so it must not be confused with the hermetic default suite.

The implementation boundary is also reflected in the crate: the public API and backend abstraction are exposed from `src/lib.rs`, while command-plane and security-sensitive implementation modules remain `pub(crate)`. Tests should therefore prefer the same public CLI/API boundaries that users depend on, adding focused unit tests for local invariants rather than coupling every test to implementation details.

## The default fake-tool harness

`tests/common/mod.rs` builds a fresh per-test environment under `$HOME/Dev/.vmcrate-test-<pid>-<n>`. It sets `HOME`, `VMCRATE_STATE_DIR`, `VMCRATE_ALLOWED_MOUNT_ROOTS`, locale, short readiness waits, and a fake-tool-first `PATH`; every invocation therefore gets isolated state and does not use the developer’s SSH configuration or VM data. `Env` removes the tree and kills fake runners on drop.

The harness supplies executable shims for:

- **Tart and vetu:** shell implementations of `list`, `pull`, `clone`, `set`, `run`, `ip`, `stop`, and `delete`. They log calls, model VM state in files, emit a deterministic IP for running guests, and keep a per-VM runner alive so lifecycle and sibling-VM behavior can be tested. The vetu shim uses its headless-only protocol and its own list shape.
- **SSH:** logs arguments and fails by default, so tests explicitly opt into success. This prevents accidental network access while still allowing assertions about exact options and guest command forwarding.
- **SCP:** logs arguments without logging secret contents and models the hosts-file round trip.
- **`expect`:** captures the generated script and the password delivered out of band through `VMCRATE_EXPECT_PASS`; tests can prove hostile passwords never enter a Tcl script.
- **rsync:** performs a small local copy with deletion and exact/subtree exclusions, allowing sanitized-mount tests to inspect the resulting host-side copy.
- **curl/open:** model OAuth body-via-stdin and browser launch while recording only safe argument information.

The shims are not mocks of arbitrary internals: they preserve the external command protocols and record calls, state transitions, arguments, bodies, and failure knobs. Tests can inject failures such as `FAKE_SSH_EXIT`, `FAKE_SCP_EXIT`, `FAKE_EXPECT_EXIT`, `RSYNC_FAIL`, and `FAKE_DISK_FAIL` to exercise error paths deterministically.

```mermaid
flowchart TD
    A["cargo test"] --> B["Rust unit tests"]
    A --> C["CLI integration tests"]
    C --> D["isolated Env"]
    D --> E["fake Tart or vetu"]
    D --> F["fake SSH SCP rsync expect curl"]
    G["VMCRATE_E2E=1 cargo test --test e2e"] --> H["gate and Tart availability check"]
    H --> I["real Tart and cached image"]
```

*The default suite stays hermetic through shims; only the explicit E2E command reaches the real backend.*

## CLI coverage and lifecycle expectations

The integration suite checks more than exit codes. Representative lifecycle tests verify configuration and mount metadata after `create`, backend calls and `--no-graphics` behavior after `start`, IP/state reporting, restart mode changes, cleanup of PID/config/mount files, and deletion of the VM. Other CLI tests cover mount policy modes (`deny`, `warn`, `--force`, and `--sanitize`), secrets, SSH configuration synchronization, compose validation, provisioning, OAuth, and vetu behavior.

When changing a command, preserve assertions at the boundary that matters:

- assert stdout/stderr and exit status for user-visible behavior;
- inspect state files and audit records for persistence and security decisions;
- inspect shim logs for the exact hypervisor, SSH, SCP, or OAuth protocol;
- use failure knobs to verify cleanup and error propagation;
- keep each test’s VM name and state isolated so parallel tests cannot observe one another.

`src/testutil.rs` is appropriate for pure filesystem unit tests. Policy-sensitive tests must create data under `$HOME/Dev`, because the mount policy intentionally treats platform system zones (including macOS’s canonicalized `/private` paths) as forbidden; the integration harness follows that rule instead of using `std::env::temp_dir()`.

## Security regression invariants

`tests/security.rs` is the security gate, not a second general CLI suite. Every change to mount validation, secret delivery, command construction, state naming, or logging should run and, where relevant, extend these focused attacks:

- **Traversal and symlink escapes:** mount paths are canonicalized before the whitelist decision. `..` cannot leave `VMCRATE_ALLOWED_MOUNT_ROOTS`, and a symlink inside an allowed directory cannot redirect a mount into `/etc` or another system zone.
- **System zones:** platform-defined system paths, the user home in the isolated test, and `/private`-style protected prefixes are denied regardless of `--force`; no mount record is written.
- **Secret stores:** the host secret store and any VM subdirectory are never mountable, even when whitelisted or passed with `--force`.
- **Secret-looking files and sanitized mounts:** default secret-pattern findings deny the entire mount, list findings, leave mount state unchanged, and write an audit decision. `--force` is an explicit warning plus audited exception, while `--sanitize` copies allowed content, excludes secret names at any depth, and marks the guest mount read-only.
- **Argv and log redaction:** secret values arrive through stdin and are stored with mode `0600`; they must not occur in CLI output, Tart/SSH/SCP shim arguments, or audit logs. Guest passwords likewise travel out of band to `expect`, never in process arguments or generated scripts.
- **Shell and state-boundary injection:** VM names, SSH users, credentials, images, and mount aliases reject traversal, shell metacharacters, and control/newline injection before state files or guest snippets are written. Guest `exec` commands are forwarded as SSH arguments rather than executed through a host shell, and SSH uses only the sandbox identity with `IdentitiesOnly=yes`.
- **Shared entrypoints:** compose mounts must pass the same security gate as direct CLI mounts; a higher-level workflow must not become a bypass.

These invariants are observable properties. A source refactor is safe only if the attack remains blocked and the audit/state side effects remain correct—not merely if a particular helper still exists.

## Real Tart E2E boundary

The E2E test runs only when `VMCRATE_E2E=1`. It then checks that `tart` is available and otherwise returns early; on supported hardware it requires Tart 2.x, Apple Silicon, and a compatible base image already pulled with `tart pull`. The test uses an isolated `$HOME/Dev/vmcrate-e2e-<pid>` tree and removes the VM and files in a `Drop` guard even after a failed assertion.

The real cycle is intentionally end-to-end: `init` creates the sandbox SSH key; `create` clones the cached image and configures a real mount; `start` boots and waits for an IP; `keyinstall` installs access; `exec` verifies the guest; the test checks the VirtioFS mount, pushes a secret over SCP, runs provisioning, checks security audit events, then stops and removes the VM and verifies Tart reports it absent. It is the evidence for integration with real Tart, real SSH, real mounts, and real guest execution—not a replacement for fast fake-tool regressions.

```mermaid
sequenceDiagram
    participant Test as E2E test
    participant CLI as vmcrate CLI
    participant Tart as real Tart
    participant Guest as guest over SSH
    Test->>CLI: init and create
    CLI->>Tart: clone and configure VM
    Test->>CLI: start
    CLI->>Tart: boot and obtain IP
    Test->>CLI: keyinstall and exec
    CLI->>Guest: install key and run checks
    Test->>CLI: secret push and provision
    CLI->>Guest: SCP secret and run script
    Test->>CLI: stop and rm
    CLI->>Tart: stop and delete VM
```

*The gated cycle validates the real backend path and its cleanup, while the default tests use the same command boundaries with deterministic shims.*

## Safe-change command set

Run the fast suite and quality checks before submitting a change:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Run the real-backend test separately and only on a prepared Apple Silicon/Tart host:

```bash
VMCRATE_E2E=1 cargo test --test e2e -- --nocapture
```

A normal `cargo test` should remain safe on machines without Tart because the default integration tests use fake hypervisor and SSH tools. Treat a successful fake run as behavioral regression evidence, not proof that a real Tart image, guest SSH service, VirtioFS mount, or host backend is available. Real Linux/vetu behavior and multi-VM networking require dedicated live runs on the corresponding host.

For live verification records, distinguish mocked test results from real VM commands and record the host/backend prerequisites. Security issues should be reported privately to the maintainers rather than filed as public issues; test output and audit excerpts must also be checked for secret values before sharing.
