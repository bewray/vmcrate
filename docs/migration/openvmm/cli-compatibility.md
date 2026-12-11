# OpenVMM CLI compatibility contract

This is a source-derived map of the current public `vmcrate` CLI (`src/cli.rs`, dispatch/handlers, and `tests/cli.rs`). Existing top-level verbs are `init`, `create`, `start`, `ssh`, `exec`, `keyinstall`, `mount`, `ip`, `stop`, `restart`, `rm`, `ps`, `pull`, `docker`, `logs`, `info`, `cp`, `sync`, `os`, `secret`, `oauth`, `provision`, `net`, `compose`, and `build`. It describes existing Tart/Vetu behavior only. Do not add command spellings or aliases for a proposed runtime before its POC gate; `sandbox` is product language, not a current command namespace.

| Requested verb | Existing command / behavior |
| --- | --- |
| `pull` / images | `vmcrate pull IMAGE` downloads an OCI/base image through selected backend. `vmcrate os list` lists supported guest OS/default images. No general image list/remove command. |
| `create` | `vmcrate create NAME [--backend tart|vetu] [--image IMAGE] [--os macos|linux] [--cpu N] [--memory MiB] [--disk GB] [--mount ...]`; clones image to a new VM. Missing OCI image may be pulled automatically. |
| `clone` | No `clone` verb. `create NAME --image SOURCE` clones a base image/local VM; `vmcrate build` materializes a reusable image from `Sandboxfile.yaml`. |
| `start` | `vmcrate start NAME [--gui]`; headless by default, waits for IP. |
| `stop` / `restart` | `vmcrate stop NAME`; `vmcrate restart NAME [--gui|--headless]`. Plain restart restarts and preserves detected display mode; specifying the already active mode is a no-op. |
| `list` / `inspect` | No such verbs. `vmcrate ps` prints a human-readable VM table; `vmcrate info NAME` prints per-VM facts. No JSON output flag or stable JSON schema. |
| `exec` / `shell` | `vmcrate exec NAME COMMAND...` runs a guest command over SSH and propagates its exit code (signal exits map to 128+signal). Interactive shell is `vmcrate ssh NAME`; there is no `shell` alias. |
| `logs` / `stats` | `vmcrate logs NAME` prints the last 50 lines of the vmcrate run log. No `stats` verb; `info` shows configured CPU/memory/disk, not live utilization. |
| `snapshot` / `restore` | No VM snapshot or restore verbs. `build` makes a reusable recipe-built image; it is not a live snapshot/restore API. |
| `desktop` | No verb. `start --gui` opens Tart graphics; Vetu rejects GUI. `restart --gui/--headless` switches display mode by restart. |
| `delete` | No verb or alias. `vmcrate rm NAME` prompts for exact `y`; any other input/EOF cancels with exit 0. `rm -f NAME` skips the prompt. |

## I/O, exits, automation

Clap supplies `--help` and `--version` (successful help/version exit 0; Clap usage errors exit 2); no shell-completion command/generator is defined. There is no global noninteractive, JSON, or machine-readable output mode. Normal success returns 0; handler errors print `ERROR: ...` to stderr and return 1. Clap argument/usage failures use Clap's parser exit behavior. Most status/data output is human-readable text; `-q` sets logging verbosity, it does not create a structured-output contract. `secret NAME set KEY` reads the secret from stdin, never argv. `rm` is the only confirmation prompt described above; EOF is safe cancellation. Preserve these distinctions in any later CLI proposal and add explicit tests before promising stable automation output.

## Existing security policy is independent of the product noun

The CLI manages **VMs**; calling an instance a “sandbox” does not change its access. Mounts require configured allowed roots and block protected zones/secret files unless the existing explicit `force` policy applies; sanitized mounts are filtered read-only copies. Vetu rejects host mounts. `docker enable NAME` is opt-in, Linux-guest-only, and grants the guest host Docker daemon authority (often root-equivalent); it is not sandbox isolation. An OpenVMM backend must preserve or explicitly redesign these gates before mutating VM state. Do not imply that OpenVMM itself makes a shared host mount or Docker socket safe.

## Migration blockers and preservation tests

Current VM metadata persists `BACKEND`, `OS`, `BASE_IMAGE`, resources and mount settings under vmcrate state; command routing depends on that identity. Tart/Vetu image registries and disk formats are backend-specific unless proven otherwise. No OpenVMM import/export or conversion compatibility is implemented or established. Define image format identity, clone semantics, state migration/rollback, and snapshot policy before reusing names/state or claiming restore compatibility.

Preserve tests for command parsing/dispatch, backend metadata routing/fail-closed behavior, CLI lifecycle cycle, create resource validation, pull/create image flow, exec exit propagation, rm prompt/EOF/force, headless/GUI restart transitions and unsupported GUI rejection, human-readable `ps`/`info`/logs, stdin secret handling, mount allow/deny/sanitize behavior, Docker access default-off/disable and lifecycle cleanup. Relevant current coverage is in `tests/cli.rs` (e.g. `full_cycle_create_up_list_stop_destroy`, `destroy_asks_confirmation`, `gui_headless_restart_cycle`, `logs_tails_the_run_log_and_reports_missing`, `every_command_refuses_a_missing_backend_binary`, and backend/mount/Docker tests). These shim tests preserve CLI behavior; they do not prove OpenVMM runtime compatibility.
