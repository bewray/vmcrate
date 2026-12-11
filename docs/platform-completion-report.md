# Platform completion report

## Verified here

- Host: macOS 27.0, arm64; Tart 2.42.0; cached Ubuntu image; 824 GiB free.
- Live smoke: isolated Ubuntu clone (2 vCPU, 2048 MiB, 20 GB), start/IP (`192.168.64.11`), stop, delete, and `tart list` absence check all passed. Existing `sandbox-dev` was not touched. Full command output: `/tmp/vmcrate-live-smoke-20261210.log`; the temporary HOME/state and generated SSH key were removed after cleanup.
- `cargo check --all-targets --locked` passed.
- `cargo check --all-targets --locked --target x86_64-unknown-linux-gnu` passed from the macOS host.
- Compose unit tests: 11 passed. Compose CLI integration tests: 18 passed, covering per-service backend config and host preflight, cross-backend link rejection, and build-on-demand. No real mixed-backend VM project was run because no Linux host was available.
- `bash -n scripts/install.sh` and `scripts/install.sh --help` passed. A temporary install from the built binary, installed `--version`, and `--uninstall` all passed; only the temporary binary and now-empty destination were removed. The installer already supports user-local destinations, explicit source binaries, replacement, and uninstall; no installer behavior change was needed.
- `.github/workflows/ci.yml` is configured for formatting, Clippy, the full shim suites on macOS, Linux library tests, targeted Vetu shim tests, integration compile checks, and installer syntax checks. CI itself was not run from this workspace.

## Not verified here

- No Linux host, Vetu binary, or Docker CLI/daemon was available. Linux/Tart and Linux/Vetu host setup and live behavior remain unverified. The Linux CI workflow is configured to exercise the Tart/Vetu mixed Compose route with shims; no CI run or live mixed project was performed here. A separate microVM runtime is not integrated; the existing `microvm` aliases continue to resolve to Vetu.
- The Tart smoke did not exercise SSH key installation, host mounts, peer networking, secrets/OAuth, Compose build/provision, or Docker socket forwarding.
- Windows and the reserved AVF/QEMU adapters have no supported host runs.
- No OpenWiki maintenance configuration, completed-run record, or maintenance tool was available. Generated `openwiki/` content was left untouched; no repository process was available to refresh it.
