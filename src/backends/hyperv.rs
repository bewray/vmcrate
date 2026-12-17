//! The Hyper-V backend: Microsoft Hyper-V driven through its PowerShell
//! surface (`powershell.exe -NoProfile -NonInteractive -Command …`).
//! Implementation behind `crate::api` — domain code never imports this
//! module directly.
//!
//! Status: `implemented (shim-tested)`. Every operation is covered by the
//! shim suite in this module (a fake `powershell.exe` that logs argv and
//! simulates the Hyper-V cmdlets with `FAKE_*` failure modes). No live
//! Hyper-V host is exercised by CI — the PowerShell contract below is
//! assembled from pinned upstream cmdlet semantics and still awaits a live
//! Windows host gate.
//!
//! cfg posture (the `fsx::windows` seam pattern, mirrored): the real adapter
//! compiles on Windows hosts **and for test builds everywhere**, so the
//! PowerShell shim suite runs in the macOS/Linux gate; production Unix
//! builds compile only the fail-closed stub ([`other_impl`]), which refuses
//! every operation with a clear Windows-host error. The single admission
//! decision stays in `backends::select` (Hyper-V) plus the Windows-only host
//! gate (`api::backend_host_supported_for_kind`).
//!
//! PowerShell contract (one `-Command` script per operation; every name and
//! path travels single-quote-escaped via [`windows_impl::ps_quote`]):
//!
//! - op — script (abridged) — notes
//! - require — `Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All` (fallback `Microsoft-Hyper-V`) must be `Enabled`, then `Get-Command Get-VM` must exist — exit 21 = feature off, exit 22 = management tools missing
//! - version — `'PowerShell ' + $PSVersionTable.PSVersion.ToString()` — the driving PowerShell version — Hyper-V itself has no CLI version
//! - clone — `New-VHD -ParentPath … -Path … -Differencing` (else `Copy-Item -LiteralPath` when the module is absent), then `New-VM -Name … -MemoryStartupBytes … -VHDPath …` — differencing disk keeps the parent read-only; full copy is the fallback
//! - set_resources — `Set-VM -Name … -ProcessorCount … -MemoryStartupBytes … -StaticMemory` — persisted in the VM config, mirrored into the registry marker
//! - set_disk_size — `Resize-VHD -LiteralPath … -SizeBytes …` behind a `Get-Command Resize-VHD` probe — exit 44 = Resize-VHD missing → fail closed (grow only — shrinking errors upstream)
//! - run_detached — `Start-VM -Name …` (detached PowerShell, output into the log file); GUI additionally spawns `vmconnect.exe localhost \<name\>` detached — the \<name\> here is the Hyper-V VM name — headless = Start-VM alone; GUI = Start-VM + the Enhanced Session viewer
//! - state_checked* — `try { (Get-VM -Name …).State } catch { 'NotFound' }` — `Running` → running, `NotFound` → absent, known off-ish states → stopped, anything else → error
//! - ip — `(Get-VMNetworkAdapter -VMName … — … IPAddresses
//! - stop` / `stop_checked — `Stop-VM -Name … -Force` — forced power-off inside the caller's deadline
//! - delete` / `delete_checked_timeout — `Remove-VM -Name … -Force`, then the per-VM state dir (differencing disk + marker) is removed — Remove-VM leaves the VHD behind on purpose — our dir carries it
//! - list` / `exists — the per-VM registry below (Get-VM state rides on `state_checked`) — vmcrate-managed VMs only — foreign host VMs never leak into `list`
//! - push mounts (A2.3) — `Enable-VMIntegrationService -VMName … -Name 'Guest Service Interface'`, then per file `Copy-VMFile -VMName … -FileSource Host -Source … -Destination … -CreateFullPath -Force` (chunked scripts, in-script retry until an internal deadline so a booting guest is waited out) — `host_mounts = limited`: one-way push-copy snapshot at start — no virtiofs, no live sync, `ro` is not enforceable on the guest copy, guest→host sync-back is not implemented (the adapter exposes no pull path and never will silently)
//!
//! Per-VM layout (this module is the vmcrate registry — Hyper-V keeps no
//! per-tool record): `$STATE_DIR/hyperv/\<vm\>/vm.conf` (0600 marker: base
//! image, parent disk, per-VM differencing disk, resources) plus the
//! differencing disk `disk.vhdx` in the same directory. Images are local
//! VHDX/VHD parent disks; remote registry references have no verified
//! Hyper-V download path and fail closed in `pull`.
//!
//! ## Mount push-copy semantics (A2.3, `host_mounts = limited`)
//!
//! Hyper-V has no shared-folder device, so mounts are materialized as a
//! **one-way snapshot copied into the guest at start**, mirroring the tart
//! integration points without a trait change: `build_run_args` encodes each
//! mount as a `--push-mount=\<alias\>:\<source\>:\<os\>` run argument (the tart
//! analogue is `--dir=NAME:HOST_PATH`; sanitized mounts encode the
//! secret-free copy under `vm_sync_root`, tart parity), and `run_detached` —
//! which the start flow already calls with those arguments — consumes the
//! markers and drives `Copy-VMFile`. The honest limits of the capability:
//!
//! - **Snapshot, not a share.** The guest receives a copy at start; host
//!   edits afterwards never reach the guest and guest edits never reach the
//!   host (sync-back is out of scope — there is no pull path; anything that
//!   would request one fails closed). `vmcrate mount add`/`sync` wording
//!   ("applied on start") stays literally true.
//! - **`ro` is advisory here.** Files land writable in the guest; the
//!   read-only flag cannot be enforced through `Copy-VMFile`.
//! - **Content filters.** Only regular files are pushed (empty directories
//!   materialize nothing); host symlinks are never followed; the walk is
//!   deterministic and hard-capped (see [`windows_impl::PUSH_MAX_FILES`]).
//! - **Destinations.** Linux guests receive files under `/mnt/shared/\<alias\>/`
//!   (matching `GuestOs::Linux::mount_root`, which the start flow prints);
//!   Windows guests under `C:\ProgramData\vmcrate\mounts\\<alias\>\` (the
//!   provisional `Z:\` display root is a virtiofs concept that `Copy-VMFile`
//!   does not honor). macOS guests are a tart capability and fail closed.
//! - **Host paths are colon-free.** The mount-spec grammar
//!   (`PATH[:ALIAS][:flags]`) rejects `:` in host paths upstream — the same
//!   constraint as tart's `--dir` — so Windows drive-letter sources
//!   (`C:\proj`) cannot be pushed; the marker parser refuses rather than
//!   splits incorrectly.
//! - **Timing.** `Copy-VMFile` needs the `Guest Service Interface`
//!   integration service and a booted guest; each chunk's script enables the
//!   service (idempotent) and retries until an internal deadline, then fails
//!   the start closed. A VM that already booted may keep running after a
//!   failed push — the error points at `vmcrate stop`.

/// The singleton Hyper-V backend (stateless — the configuration carries settings).
pub(crate) static HYPERV: HyperVBackend = HyperVBackend;

/// Microsoft Hyper-V via its PowerShell management surface (Windows hosts,
/// Windows/Linux guests).
pub(crate) struct HyperVBackend;

/// The PowerShell adapter. Compiled on Windows hosts and for test builds
/// everywhere (`fsx::windows` seam posture), so the shim suite below runs in
/// the macOS/Linux gate; production Unix builds never see this module.
#[cfg(any(windows, test))]
mod windows_impl {
    use super::HyperVBackend;
    use crate::backends::{
        Backend, BackendKind, MUTATE_TIMEOUT, QUERY_TIMEOUT, RunMode, run_bounded,
    };
    use crate::config::Config;
    use crate::fsx::which;
    use crate::platform::GuestOs;
    use anyhow::{Context, Result, anyhow, bail};
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;

    /// Per-VM state root under the vmcrate state dir.
    const REGISTRY_ROOT: &str = "hyperv";
    /// The registry marker inside a per-VM dir (`clone` writes it).
    const INSTANCE_FILE: &str = "vm.conf";
    /// The per-VM differencing disk (created by `clone`).
    const DISK_FILE: &str = "disk.vhdx";
    /// The GUI marker run argument (`build_run_args` emits it; `run_detached`
    /// consumes it — the Hyper-V analogue of tart's `--no-graphics` absence).
    const VMCONNECT_ARG: &str = "--vmconnect";
    /// The push-copy mount marker run argument (`build_run_args` emits
    /// `{PUSH_MOUNT_ARG}=<alias>:<source>:<os>` per mount — the tart analogue
    /// of `--dir=NAME:HOST_PATH`; `run_detached` consumes it via
    /// `Copy-VMFile`, see the module header for the capability limits).
    const PUSH_MOUNT_ARG: &str = "--push-mount";

    /// The PowerShell binary env fallback (A2.2 seam, A2.6 promotion): the
    /// `HYPERV_POWERSHELL` config key is consulted first through the
    /// `Config`, and `config::load` folds this very variable in on top of
    /// config.toml — so end users keep one knob per layer. The raw env read
    /// below remains the fallback for Configs built outside the loader (the
    /// shim tests) and doubles as a pwsh escape hatch.
    const POWERSHELL_ENV: &str = "VMCRATE_HYPERV_POWERSHELL";
    const POWERSHELL_DEFAULT: &str = "powershell.exe";
    /// The Enhanced Session viewer binary (same config-first seam: the
    /// `HYPERV_VMCONNECT` config key first, this env override as the
    /// fallback for loader-less Configs).
    const VMCONNECT_ENV: &str = "VMCRATE_HYPERV_VMCONNECT";
    const VMCONNECT_DEFAULT: &str = "vmconnect.exe";

    /// Probe exit codes — must stay in sync with the `require` script and the
    /// fake PowerShell shim.
    const EXIT_FEATURE_OFF: i32 = 21;
    const EXIT_NO_CMDLET: i32 = 22;
    /// `set_disk_size` exit code when the `Resize-VHD` cmdlet is missing.
    const EXIT_NO_RESIZE: i32 = 44;

    /// Seconds one push script retries a failing `Copy-VMFile` internally
    /// before giving up — a guest that is still booting is waited out, then
    /// the start fails closed. Kept well under `MUTATE_TIMEOUT` (the process
    /// deadline) so the bounded runner never truncates the retry budget.
    const PUSH_RETRY_SECS: u64 = 60;
    /// Maximum regular files pushed for one mount (fail closed beyond — a
    /// push-copy is for config/code-sized directories, not bulk transfer).
    const PUSH_MAX_FILES: usize = 512;
    /// Files per PowerShell invocation. The script travels as ONE argv entry
    /// and a Windows command line is capped near 32 KiB, so each chunk keeps
    /// the script far below it even with long host and guest paths.
    const PUSH_FILES_PER_SCRIPT: usize = 40;

    /// The PowerShell binary: the `HYPERV_POWERSHELL` config key first (the
    /// loader already folds `VMCRATE_HYPERV_POWERSHELL` in on top of
    /// config.toml, so env stays strongest through `config::load`), then the
    /// raw env seam (Configs built outside the loader — the shim tests),
    /// then the default.
    fn powershell_bin(cfg: &Config) -> String {
        let configured = cfg.hyperv_powershell.trim();
        if !configured.is_empty() {
            return configured.to_string();
        }
        std::env::var(POWERSHELL_ENV).unwrap_or_else(|_| POWERSHELL_DEFAULT.to_string())
    }

    /// The Enhanced Session viewer: the `HYPERV_VMCONNECT` config key first,
    /// then the raw env seam, then the default (same layering as
    /// [`powershell_bin`]).
    fn vmconnect_bin(cfg: &Config) -> String {
        let configured = cfg.hyperv_vmconnect.trim();
        if !configured.is_empty() {
            return configured.to_string();
        }
        std::env::var(VMCONNECT_ENV).unwrap_or_else(|_| VMCONNECT_DEFAULT.to_string())
    }

    /// One PowerShell invocation: `<powershell> -NoProfile -NonInteractive
    /// -Command <script>` under the bounded runner (hard deadline, output
    /// into private temp files so a full pipe cannot deadlock).
    fn ps(
        cfg: &Config,
        script: &str,
        timeout: Duration,
        operation: &str,
    ) -> Result<std::process::Output> {
        let mut command = Command::new(powershell_bin(cfg));
        command
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-Command")
            .arg(script);
        run_bounded(&mut command, timeout, operation)
    }

    /// Single-quote a value for safe embedding into a PowerShell script
    /// (PowerShell doubles embedded single quotes inside literal strings).
    fn ps_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "''"))
    }

    /// `$STATE_DIR/hyperv` — the per-VM registry root.
    fn instance_root(cfg: &Config) -> PathBuf {
        cfg.state_dir.join(REGISTRY_ROOT)
    }

    /// `$STATE_DIR/hyperv/<vm>` — one instance dir (marker + differencing disk).
    fn instance_dir(cfg: &Config, name: &str) -> PathBuf {
        instance_root(cfg).join(name)
    }

    /// A VM name must be one safe path component AND literal-safe for
    /// Hyper-V's wildcard-expanding `-Name` parameters (`*?[ ]` are wildcard
    /// metacharacters and `Get-VM` has no literal-name switch).
    fn validate_instance_name(name: &str) -> Result<()> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
            || name.contains(['*', '?', '[', ']'])
        {
            bail!("VM name '{name}' is not a safe Hyper-V instance name");
        }
        Ok(())
    }

    /// All names with a `vm.conf` registry marker, sorted. A missing registry
    /// root is an empty registry (nothing was created yet); anything else
    /// fails closed.
    fn registry_names(cfg: &Config) -> Result<Vec<String>> {
        let entries = match fs::read_dir(instance_root(cfg)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(error) => {
                return Err(anyhow::Error::new(error).context(format!(
                    "cannot enumerate the Hyper-V instance registry in {}",
                    instance_root(cfg).display()
                )));
            }
        };
        let mut names = Vec::new();
        for entry in entries {
            let path = entry.map_err(anyhow::Error::from)?.path();
            if path.join(INSTANCE_FILE).is_file()
                && let Some(name) = path.file_name()
            {
                names.push(name.to_string_lossy().to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    fn registry_exists(cfg: &Config, name: &str) -> Result<bool> {
        validate_instance_name(name)?;
        Ok(instance_dir(cfg, name).join(INSTANCE_FILE).is_file())
    }

    /// Read the instance metadata (0600 `vm.conf`, written by `clone` /
    /// `set_resources`).
    fn read_instance(cfg: &Config, name: &str) -> Result<BTreeMap<String, String>> {
        validate_instance_name(name)?;
        let path = instance_dir(cfg, name).join(INSTANCE_FILE);
        let src = fs::read_to_string(&path).with_context(|| {
            format!(
                "VM '{name}' is not a Hyper-V instance (missing {}); clone it first",
                path.display()
            )
        })?;
        Ok(crate::state::parse_conf(&src))
    }

    fn instance_value<'a>(inst: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
        inst.get(key)
            .map(String::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow!("Hyper-V instance metadata is missing {key}"))
    }

    /// Serialize instance metadata as KEY=value lines (sorted by key,
    /// matching `State::write_conf`).
    fn conf_text(kv: &BTreeMap<String, String>) -> String {
        let mut s = String::new();
        for (k, v) in kv {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        }
        s
    }

    /// A private per-VM dir. On Unix this is the 0700 guarantee every private
    /// state dir carries; on Windows hosts the state layer itself still fails
    /// closed (`fsx::windows`), so the plain mode-less creation here never
    /// runs in production until that seam lands.
    fn private_dir(path: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .with_context(|| format!("cannot create the private dir {}", path.display()))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(path)
                .with_context(|| format!("cannot create the private dir {}", path.display()))?;
        }
        Ok(())
    }

    /// Hyper-V images are local VHDX/VHD parent disks. Remote registry
    /// references have no verified Hyper-V download path — fail closed.
    fn local_disk_image(image: &str) -> Result<()> {
        let path = Path::new(image);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if path.is_file() && matches!(ext.as_deref(), Some("vhdx") | Some("vhd")) {
            return Ok(());
        }
        bail!(
            "Hyper-V images are local VHDX/VHD parent disks and '{image}' is not one; there is \
             no verified remote image download path for Hyper-V — download the disk yourself \
             and pass its path"
        )
    }

    /// Positive vCPU count for `Set-VM -ProcessorCount` / `New-VM`.
    fn cpu_count(cpu: &str) -> Result<u32> {
        let parsed: u32 = cpu
            .trim()
            .parse()
            .map_err(|_| anyhow!("cpu '{cpu}': expected a positive integer (vCPU count)"))?;
        if parsed == 0 {
            bail!("cpu must be positive");
        }
        Ok(parsed)
    }

    /// Startup bytes for `-MemoryStartupBytes` / `Resize-VHD -SizeBytes`.
    fn memory_bytes(memory: &str) -> Result<u64> {
        let mib: u64 = memory
            .trim()
            .parse()
            .map_err(|_| anyhow!("memory '{memory}': expected a positive integer (MiB)"))?;
        if mib == 0 {
            bail!("memory must be positive");
        }
        mib.checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow!("memory '{memory}' MiB overflows the StartupBytes range"))
    }

    /// Byte size for `Resize-VHD -SizeBytes` from a GB amount.
    fn disk_bytes(disk_gb: &str) -> Result<u64> {
        let gb: u64 = disk_gb.trim().parse().map_err(|_| {
            anyhow!("disk '{disk_gb}': expected a size in GB as a positive integer")
        })?;
        if gb == 0 {
            bail!("disk size must be positive");
        }
        gb.checked_mul(1024 * 1024 * 1024)
            .ok_or_else(|| anyhow!("disk '{disk_gb}' GB overflows the Resize-VHD size range"))
    }

    /// Strict parser for `Get-VM` state output: `Running` → running,
    /// `NotFound` → absent (`None`), the known off-ish states → stopped;
    /// anything else (empty, multi-line, unknown token) is malformed — an
    /// error, never a guess.
    fn parse_state_checked(out: &str, name: &str) -> Result<Option<String>> {
        let state = out.trim();
        if state.is_empty() {
            bail!("Get-VM returned no state for VM '{name}'");
        }
        if state.lines().count() != 1 {
            bail!("unrecognized Get-VM state output for VM '{name}': {state}");
        }
        if state == "NotFound" {
            return Ok(None);
        }
        match state {
            "Running" => Ok(Some("running".to_string())),
            // every known non-running Hyper-V state reads as stopped in our
            // shared vocabulary (lifecycle only branches on running/stopped)
            "Off" | "Saved" | "Paused" | "Stopping" | "Critical" => Ok(Some("stopped".to_string())),
            other => bail!("unrecognized Get-VM state for VM '{name}': '{other}'"),
        }
    }

    /// Best-effort IP parse: the first non-empty stdout line, or `None`.
    fn parse_ip(out: &str) -> Option<String> {
        out.lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_string)
    }

    fn require_script() -> String {
        // Get-WindowsOptionalFeature needs the feature name the Windows SKU
        // publishes: `Microsoft-Hyper-V-All` on clients, `Microsoft-Hyper-V`
        // as the documented fallback. The `Get-VM` cmdlet probe catches
        // hosts where the feature is enabled but the management tools are
        // not (the PowerShell surface this backend drives must exist).
        "$f = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All\n\
         if (-not $f) { $f = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V }\n\
         if (-not $f -or $f.State -ne 'Enabled') { exit 21 }\n\
         if (-not (Get-Command Get-VM -ErrorAction SilentlyContinue)) { exit 22 }\n\
         Write-Output 'ok'\n"
            .to_string()
    }

    fn version_script() -> String {
        "Write-Output ('PowerShell ' + $PSVersionTable.PSVersion.ToString())\n".to_string()
    }

    fn state_script(name: &str) -> String {
        format!(
            "try {{ Write-Output (Get-VM -Name {} -ErrorAction Stop).State }} \
             catch {{ Write-Output 'NotFound' }}\n",
            ps_quote(name)
        )
    }

    fn ip_script(name: &str) -> String {
        format!(
            "try {{ Write-Output (Get-VMNetworkAdapter -VMName {} -ErrorAction Stop | \
             ForEach-Object {{ $_.IPAddresses }} | Select-Object -First 1) }} catch {{ }}\n",
            ps_quote(name)
        )
    }

    fn start_script(name: &str) -> String {
        format!("Start-VM -Name {} -ErrorAction Stop\n", ps_quote(name))
    }

    fn stop_script(name: &str) -> String {
        format!(
            "Stop-VM -Name {} -Force -ErrorAction Stop\n",
            ps_quote(name)
        )
    }

    fn remove_script(name: &str) -> String {
        format!(
            "Remove-VM -Name {} -Force -ErrorAction Stop\n",
            ps_quote(name)
        )
    }

    fn resources_script(name: &str, cpu: u32, startup_bytes: u64) -> String {
        format!(
            "Set-VM -Name {} -ProcessorCount {} -MemoryStartupBytes {} -StaticMemory \
             -ErrorAction Stop\n",
            ps_quote(name),
            cpu,
            startup_bytes
        )
    }

    /// Clone script: differencing disk off the parent (module present) or a
    /// full copy (module absent), then the VM registration.
    fn clone_script(image: &str, diff_disk: &str, name: &str, startup_bytes: u64) -> String {
        format!(
            "$ErrorActionPreference = 'Stop'\n\
             $diff = {}\n\
             if (Get-Command New-VHD -ErrorAction SilentlyContinue) {{\n\
             \x20 New-VHD -ParentPath {} -Path $diff -Differencing | Out-Null\n\
             }} else {{\n\
             \x20 Copy-Item -LiteralPath {} -Destination $diff\n\
             }}\n\
             New-VM -Name {} -MemoryStartupBytes {} -VHDPath $diff | Out-Null\n\
             Write-Output 'ok'\n",
            ps_quote(diff_disk),
            ps_quote(image),
            ps_quote(image),
            ps_quote(name),
            startup_bytes
        )
    }

    /// Resize script: the cmdlet probe makes a missing Hyper-V PowerShell
    /// module an explicit exit code instead of a cryptic command error.
    fn resize_script(disk: &str, size_bytes: u64) -> String {
        format!(
            "if (-not (Get-Command Resize-VHD -ErrorAction SilentlyContinue)) {{ exit {EXIT_NO_RESIZE} }}\n\
             Resize-VHD -LiteralPath {} -SizeBytes {} -ErrorAction Stop\n",
            ps_quote(disk),
            size_bytes
        )
    }

    /// Assemble one `--push-mount` marker (`build_run_args`, pure). The
    /// grammar is `<alias>:<source>:<os>` — the mount-spec parser rejects `:`
    /// in aliases and host paths upstream, so the first two colons are
    /// unambiguous (a Windows drive-letter source can never enter a marker;
    /// the parser refuses rather than splits incorrectly).
    fn push_mount_arg(alias: &str, source: &str, os: &str) -> String {
        format!("{PUSH_MOUNT_ARG}={alias}:{source}:{os}")
    }

    /// One parsed [`PUSH_MOUNT_ARG`] marker.
    #[derive(Debug)]
    struct PushMount {
        alias: String,
        source: PathBuf,
        guest: GuestOs,
    }

    /// Parse a `--push-mount` marker (`run_detached`, the consume side).
    /// Fails closed on any malformed or unsafe piece — markers only ever
    /// travel from `build_run_args`, but they are guest destination paths, so
    /// a hostile alias must never reach `Copy-VMFile -Destination`.
    fn parse_push_mount_arg(arg: &str) -> Result<PushMount> {
        let rest = arg
            .strip_prefix(PUSH_MOUNT_ARG)
            .and_then(|r| r.strip_prefix('='))
            .ok_or_else(|| anyhow!("'{arg}' is not a {PUSH_MOUNT_ARG} marker"))?;
        let (alias, rest) = rest
            .split_once(':')
            .ok_or_else(|| anyhow!("push-mount marker '{arg}': missing ':<source>:<os>'"))?;
        let (source, os) = rest
            .split_once(':')
            .ok_or_else(|| anyhow!("push-mount marker '{arg}': missing ':<os>'"))?;
        if alias.is_empty() || source.is_empty() || os.is_empty() {
            bail!("push-mount marker '{arg}': empty alias, source or guest OS");
        }
        // the alias becomes a guest-side destination component: keep it one
        // safe token (the policy layer already enforces the same shape at
        // `mount add`; this is the boundary re-check)
        if alias.contains(['/', '\\', ':']) || alias == "." || alias == ".." {
            bail!("push-mount marker '{arg}': unsafe alias '{alias}'");
        }
        let guest = GuestOs::parse(os).ok_or_else(|| {
            anyhow!(
                "push-mount marker '{arg}': unknown guest OS '{os}' — the source path must not \
                 contain ':' (a Windows drive letter is not supported by the mount spec)"
            )
        })?;
        if guest == GuestOs::Macos {
            bail!(
                "push-mount marker '{arg}': macOS guests are a tart capability — Hyper-V \
                 push-copy targets Windows and Linux guests"
            );
        }
        Ok(PushMount {
            alias: alias.to_string(),
            source: PathBuf::from(source),
            guest,
        })
    }

    /// The guest-side push root per guest OS. Push-copy destinations are
    /// real filesystem paths: Linux matches `GuestOs::Linux::mount_root`
    /// (the start flow prints that root, so it must agree); Windows uses
    /// `C:\ProgramData\vmcrate\mounts` (exists on every Windows guest — the
    /// provisional `Z:\` display root is a virtiofs concept `Copy-VMFile`
    /// does not honor).
    fn guest_push_root(guest: GuestOs) -> Result<&'static str> {
        match guest {
            GuestOs::Linux => Ok("/mnt/shared"),
            GuestOs::Windows => Ok(r"C:\ProgramData\vmcrate\mounts"),
            GuestOs::Macos => bail!(
                "macOS guests are a tart capability — Hyper-V push-copy targets Windows and \
                 Linux guests"
            ),
        }
    }

    /// Full guest destination path of one pushed file.
    fn push_destination(root: &str, alias: &str, rel: &str, guest: GuestOs) -> String {
        if guest == GuestOs::Windows {
            format!(r"{root}\{alias}\{}", rel.replace('/', "\\"))
        } else {
            format!("{root}/{alias}/{rel}")
        }
    }

    /// Enumerate one mount's host files: deterministic (sorted) recursive
    /// walk, regular files only, host symlinks never followed (a mount must
    /// not pull state from outside its policy-checked root). Hard-capped at
    /// [`PUSH_MAX_FILES`] — fail closed with an actionable message instead of
    /// silently truncating the snapshot.
    fn collect_push_files(dir: &Path) -> Result<Vec<(PathBuf, String)>> {
        let mut files = Vec::new();
        let mut pending = vec![(dir.to_path_buf(), String::new())];
        while let Some((base, rel)) = pending.pop() {
            let mut entries: Vec<fs::DirEntry> = fs::read_dir(&base)
                .with_context(|| format!("cannot read the mount directory {}", base.display()))?
                .collect::<std::io::Result<_>>()
                .map_err(anyhow::Error::from)?;
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                let child_rel = if rel.is_empty() {
                    name
                } else {
                    format!("{rel}/{name}")
                };
                let meta = fs::symlink_metadata(&path)
                    .with_context(|| format!("cannot inspect {}", path.display()))?;
                if meta.is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    pending.push((path, child_rel));
                } else if meta.is_file() {
                    if files.len() >= PUSH_MAX_FILES {
                        bail!(
                            "mount {} carries more than {PUSH_MAX_FILES} files — the \
                             Copy-VMFile push-copy budget is exceeded; push a smaller \
                             directory or copy files with `vmcrate cp`",
                            dir.display()
                        );
                    }
                    files.push((path, child_rel));
                }
            }
        }
        files.sort_by(|a, b| a.1.cmp(&b.1));
        Ok(files)
    }

    /// The push script for one chunk of files: enable the copy channel (the
    /// `Guest Service Interface` integration service — idempotent), then
    /// `Copy-VMFile` each pair, retrying each file until the internal
    /// deadline so a guest that is still booting is waited out; past the
    /// deadline the exception propagates and the script exits non-zero with
    /// the PowerShell error on stderr.
    fn push_script(name: &str, files: &[(&str, &str)]) -> String {
        let mut s = format!(
            "$ErrorActionPreference = 'Stop'\n\
             Enable-VMIntegrationService -VMName {} -Name 'Guest Service Interface' \
             -ErrorAction Stop\n\
             $deadline = (Get-Date).AddSeconds({PUSH_RETRY_SECS})\n",
            ps_quote(name)
        );
        for (source, destination) in files {
            s.push_str(&format!(
                "while ($true) {{ try {{ Copy-VMFile -VMName {} -FileSource Host -Source {} \
                 -Destination {} -CreateFullPath -Force -ErrorAction Stop; break }} catch {{ \
                 if ((Get-Date) -gt $deadline) {{ throw }}; Start-Sleep -Seconds 2 }} }}\n",
                ps_quote(name),
                ps_quote(source),
                ps_quote(destination)
            ));
        }
        s.push_str("Write-Output 'ok'\n");
        s
    }

    /// Spawn a detached child (own process group on Unix; detached +
    /// new-process-group flags on Windows), stdout/stderr into the log file,
    /// stdin null. The parent never waits — the child re-parents on exit, so
    /// no zombie is left behind in the CLI flow.
    fn spawn_detached(bin: &str, args: &[String], log_file: &Path) -> Result<u32> {
        let log = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(log_file)
            }
            #[cfg(not(unix))]
            {
                fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(log_file)
            }
        }
        .with_context(|| format!("cannot open the log file {}", log_file.display()))?;
        let stderr = log.try_clone().context("failed to clone the log handle")?;
        let mut command = Command::new(bin);
        command
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(log))
            .stderr(std::process::Stdio::from(stderr));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Own process group: terminal signals cannot reach the VM runner.
            command.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        }
        let child = command
            .spawn()
            .with_context(|| format!("failed to spawn {bin}"))?;
        Ok(child.id())
    }

    impl Backend for HyperVBackend {
        fn kind(&self) -> BackendKind {
            BackendKind::HyperV
        }

        /// Hyper-V availability probe: the PowerShell binary must exist, the
        /// `Microsoft-Hyper-V` optional feature must be Enabled, and the
        /// `Get-VM` cmdlet (the management surface every other op drives)
        /// must be present. Every absence gets an actionable error.
        fn require(&self, cfg: &Config) -> Result<()> {
            let bin = powershell_bin(cfg);
            if which(&bin).is_none() {
                bail!(
                    "PowerShell ('{bin}') not found — the hyperv backend shells out to \
                     powershell.exe (Get-VM/Start-VM); install Windows PowerShell or set the \
                     HYPERV_POWERSHELL config key (env: {POWERSHELL_ENV})"
                );
            }
            let out = ps(
                cfg,
                &require_script(),
                QUERY_TIMEOUT,
                "Hyper-V availability probe",
            )?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                match out.status.code() {
                    Some(EXIT_FEATURE_OFF) => bail!(
                        "the Hyper-V feature is not enabled on this host — run an elevated \
                         PowerShell: Enable-WindowsOptionalFeature -Online -FeatureName \
                         Microsoft-Hyper-V-All (and reboot), then retry"
                    ),
                    Some(EXIT_NO_CMDLET) => bail!(
                        "the Hyper-V PowerShell module is missing (Get-VM not found) — install \
                         the Hyper-V Management Tools / PowerShell module"
                    ),
                    _ => bail!(
                        "Hyper-V availability probe failed ({}): {} — an elevated shell may be \
                         required for Get-WindowsOptionalFeature",
                        out.status,
                        err.trim()
                    ),
                }
            }
            Ok(())
        }

        /// The driving PowerShell version (Hyper-V has no CLI version to
        /// probe); "ok" when the output cannot be read — tart/vetu parity.
        fn version(&self, cfg: &Config) -> String {
            ps(
                cfg,
                &version_script(),
                QUERY_TIMEOUT,
                "PowerShell version probe",
            )
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ok".to_string())
        }

        /// The vmcrate-managed registry: one name per instance dir. Foreign
        /// host VMs never leak into the listing.
        fn list(&self, cfg: &Config) -> Result<Vec<String>> {
            registry_names(cfg)
        }

        fn exists(&self, cfg: &Config, name: &str) -> Result<bool> {
            registry_exists(cfg, name)
        }

        /// Honest status from the registry + `Get-VM` (best effort).
        fn state(&self, cfg: &Config, name: &str) -> Option<String> {
            self.state_checked(cfg, name).ok().flatten()
        }

        fn state_checked(&self, cfg: &Config, name: &str) -> Result<Option<String>> {
            self.state_checked_timeout(cfg, name, QUERY_TIMEOUT)
        }

        fn state_checked_timeout(
            &self,
            cfg: &Config,
            name: &str,
            timeout: Duration,
        ) -> Result<Option<String>> {
            if !registry_exists(cfg, name)? {
                return Ok(None);
            }
            let out = ps(cfg, &state_script(name), timeout, "Get-VM state query")?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "Get-VM failed while checking VM '{name}' status ({}): {}",
                    out.status,
                    err.trim()
                );
            }
            parse_state_checked(&String::from_utf8_lossy(&out.stdout), name)
        }

        fn running(&self, cfg: &Config, name: &str) -> bool {
            self.state(cfg, name).as_deref() == Some("running")
        }

        /// `Get-VMNetworkAdapter -IPAddresses`, first address; `None` while
        /// DHCP has not answered yet. VMs outside the registry never spawn
        /// PowerShell.
        fn ip(&self, cfg: &Config, name: &str) -> Option<String> {
            if !registry_exists(cfg, name).ok()? {
                return None;
            }
            let out = ps(
                cfg,
                &ip_script(name),
                QUERY_TIMEOUT,
                "Get-VMNetworkAdapter query",
            )
            .ok()?;
            if !out.status.success() {
                return None;
            }
            parse_ip(&String::from_utf8_lossy(&out.stdout))
        }

        fn require_running(&self, cfg: &Config, name: &str) -> Result<String> {
            if self.state_checked(cfg, name)?.as_deref() != Some("running") {
                bail!("VM '{name}' is not running. Try: vmcrate start {name}");
            }
            let ip = self.ip(cfg, name).unwrap_or_default();
            if ip.is_empty() {
                bail!("VM '{name}' is running but has no IP yet — wait a few seconds");
            }
            Ok(ip)
        }

        /// A local VHDX/VHD parent disk needs no download (it is already the
        /// cache); anything else fails closed — no verified remote path.
        fn pull(&self, _cfg: &Config, image: &str) -> Result<()> {
            local_disk_image(image)
        }

        /// Materialize a VM from a local parent disk: a differencing disk is
        /// cloned off it (full copy when the `New-VHD` module is absent),
        /// `New-VM` registers the VM, and the `vm.conf` registry marker
        /// records the layout. The clone never owns the parent — the
        /// differencing disk keeps it read-only.
        fn clone(&self, cfg: &Config, image: &str, name: &str) -> Result<()> {
            validate_instance_name(name)?;
            if registry_exists(cfg, name)? {
                bail!("Hyper-V instance '{name}' already exists");
            }
            local_disk_image(image)?;
            let startup_bytes = memory_bytes(&cfg.default_memory_mb)?;
            let dir = instance_dir(cfg, name);
            // private per-VM dir first: New-VHD / Copy-Item need the parent
            // directory of the differencing disk to exist
            private_dir(&dir)?;
            let diff_disk = dir.join(DISK_FILE);
            let out = ps(
                cfg,
                &clone_script(image, &diff_disk.to_string_lossy(), name, startup_bytes),
                MUTATE_TIMEOUT,
                "hyper-v clone",
            )?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "hyper-v clone of '{image}' into '{name}' failed ({}): {}",
                    out.status,
                    err.trim()
                );
            }
            let mut inst = BTreeMap::new();
            inst.insert("BASE_IMAGE".to_string(), image.to_string());
            inst.insert("PARENT_DISK".to_string(), image.to_string());
            inst.insert("DISK".to_string(), diff_disk.to_string_lossy().to_string());
            inst.insert("CPU".to_string(), cfg.default_cpu.clone());
            inst.insert("MEMORY_MB".to_string(), cfg.default_memory_mb.clone());
            let marker = dir.join(INSTANCE_FILE);
            crate::fsx::write_atomic(&marker, &conf_text(&inst), 0o600)
                .with_context(|| format!("cannot write {}", marker.display()))?;
            Ok(())
        }

        /// Persist CPU/memory on the Hyper-V VM (`Set-VM`, static memory so
        /// the startup bytes are honored) and mirror the values into the
        /// registry marker.
        fn set_resources(&self, cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
            let cpu = cpu_count(cpu)?;
            let startup_bytes = memory_bytes(memory)?;
            let mut inst = read_instance(cfg, name)?;
            let out = ps(
                cfg,
                &resources_script(name, cpu, startup_bytes),
                MUTATE_TIMEOUT,
                "hyper-v set resources",
            )?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "Set-VM failed for VM '{name}' ({}): {}",
                    out.status,
                    err.trim()
                );
            }
            inst.insert("CPU".to_string(), cpu.to_string());
            inst.insert(
                "MEMORY_MB".to_string(),
                (startup_bytes / (1024 * 1024)).to_string(),
            );
            let path = instance_dir(cfg, name).join(INSTANCE_FILE);
            crate::fsx::write_atomic(&path, &conf_text(&inst), 0o600)
                .with_context(|| format!("cannot update {}", path.display()))?;
            Ok(())
        }

        /// `Resize-VHD` on the recorded per-VM disk — only when the Hyper-V
        /// PowerShell module provides the cmdlet (exit 44 → fail closed with
        /// an actionable error). Resize-VHD refuses shrinking by itself.
        fn set_disk_size(&self, cfg: &Config, name: &str, disk_gb: &str) -> Result<()> {
            let size = disk_bytes(disk_gb)?;
            let inst = read_instance(cfg, name)?;
            let disk = instance_value(&inst, "DISK")?.to_string();
            let out = ps(
                cfg,
                &resize_script(&disk, size),
                MUTATE_TIMEOUT,
                "hyper-v resize disk",
            )?;
            if !out.status.success() {
                if out.status.code() == Some(EXIT_NO_RESIZE) {
                    bail!(
                        "Resize-VHD is not available (the Hyper-V PowerShell module is \
                         missing) — install the Hyper-V Management Tools to resize VM '{name}'"
                    );
                }
                let err = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "Resize-VHD failed for VM '{name}' ({}): {}",
                    out.status,
                    err.trim()
                );
            }
            Ok(())
        }

        /// Best-effort `Stop-VM -Force` (quiet — errors are not failures).
        fn stop(&self, cfg: &Config, name: &str) {
            let _ = ps(cfg, &stop_script(name), QUERY_TIMEOUT, "hyper-v stop");
        }

        /// Checked `Stop-VM -Force` inside the caller's lifecycle deadline.
        fn stop_checked(&self, cfg: &Config, name: &str, timeout: Duration) -> Result<()> {
            let out = ps(cfg, &stop_script(name), timeout, "hyper-v stop")?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "Stop-VM failed for VM '{name}' ({}): {}",
                    out.status,
                    err.trim()
                );
            }
            Ok(())
        }

        /// Best-effort delete: `Remove-VM -Force`, then remove the whole
        /// instance dir (the differencing disk and the registry marker die
        /// with it).
        fn delete(&self, cfg: &Config, name: &str) {
            if validate_instance_name(name).is_err() {
                return;
            }
            let _ = ps(cfg, &remove_script(name), QUERY_TIMEOUT, "hyper-v delete");
            let _ = fs::remove_dir_all(instance_dir(cfg, name));
        }

        fn delete_checked_timeout(
            &self,
            cfg: &Config,
            name: &str,
            timeout: Duration,
        ) -> Result<()> {
            validate_instance_name(name)?;
            let out = ps(cfg, &remove_script(name), timeout, "hyper-v delete")?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                bail!(
                    "Remove-VM failed for VM '{name}' ({}): {}",
                    out.status,
                    err.trim()
                );
            }
            let dir = instance_dir(cfg, name);
            fs::remove_dir_all(&dir).with_context(|| {
                format!("cannot remove the Hyper-V instance dir {}", dir.display())
            })?;
            if dir.exists() {
                bail!(
                    "the Hyper-V instance dir {} still exists after delete",
                    dir.display()
                );
            }
            Ok(())
        }

        /// Detached start: `Start-VM` runs in its own detached PowerShell
        /// (output into the log file, own process group); GUI mode then
        /// launches `vmconnect.exe localhost <name>` — the Enhanced Session
        /// viewer — as a second detached child. The returned pid is the VM
        /// runner (headless) / the viewer (GUI); Hyper-V's `Get-VM` state is
        /// the authoritative liveness source either way.
        fn run_detached(&self, cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
            if args.iter().any(|arg| arg.starts_with(PUSH_MOUNT_ARG)) {
                crate::security::require_host_mount_admission()?;
            }
            let name = args
                .last()
                .map(String::as_str)
                .ok_or_else(|| anyhow!("run args must end with the VM name"))?;
            validate_instance_name(name)?;
            if !registry_exists(cfg, name)? {
                bail!("VM '{name}' is not a Hyper-V instance (missing vm.conf); clone it first");
            }
            if self.state_checked(cfg, name)?.as_deref() == Some("running") {
                bail!("VM '{name}' is already running");
            }
            let runner_pid = spawn_detached(
                &powershell_bin(cfg),
                &[
                    "-NoProfile".to_string(),
                    "-NonInteractive".to_string(),
                    "-Command".to_string(),
                    start_script(name),
                ],
                log_file,
            )
            .with_context(|| format!("failed to start VM '{name}' via Start-VM"))?;
            // A2.3: materialize the push-copy mounts (`--push-mount` markers
            // from `build_run_args`) while the guest boots. Bounded and
            // blocking: each chunk retries `Copy-VMFile` until its internal
            // deadline, then fails the start closed — the VM may already be
            // running at that point (Hyper-V keeps it up; the error points at
            // `vmcrate stop`).
            self.push_mounts(cfg, name, args)?;
            if !args.iter().any(|a| a == VMCONNECT_ARG) {
                return Ok(runner_pid);
            }
            // GUI mode: the Enhanced Session viewer must exist before we
            // claim a GUI start (fail closed with an actionable pointer).
            // `which` also accepts an explicit config path, so the config
            // key (and its env fallback) stays verified.
            let viewer = vmconnect_bin(cfg);
            if which(&viewer).is_none() {
                bail!(
                    "vmconnect.exe not found — install the Hyper-V Management Tools (Enhanced \
                     Session viewer) or set the HYPERV_VMCONNECT config key (env: \
                     {VMCONNECT_ENV})"
                );
            }
            spawn_detached(
                &viewer,
                &["localhost".to_string(), name.to_string()],
                log_file,
            )
            .with_context(|| {
                format!("VM '{name}' was started but the vmconnect viewer failed to launch")
            })
        }

        /// GUI detection from ps lines: a Hyper-V VM itself has no
        /// name-carrying host process, so the only name-carrying line is the
        /// vmconnect viewer. `detect_run_mode` guards on `Get-VM` state ==
        /// running before this is consulted, so no viewer line means the VM
        /// runs headless (`Some(Headless)`, never `None` for a running VM).
        fn run_mode_from_ps(&self, ps: &[String], name: &str) -> Option<RunMode> {
            if validate_instance_name(name).is_err() {
                return None;
            }
            let gui = ps.iter().any(|line| {
                line.to_ascii_lowercase().contains("vmconnect")
                    && line.split_whitespace().any(|t| t.trim_matches('"') == name)
            });
            Some(if gui { RunMode::Gui } else { RunMode::Headless })
        }

        /// Pure assembly of the run arguments (capability checks happen
        /// before this): GUI carries the [`VMCONNECT_ARG`] marker that
        /// `run_detached` consumes; every mount carries a
        /// [`PUSH_MOUNT_ARG`] marker (the tart `--dir` analogue — sanitized
        /// mounts encode the secret-free copy under `vm_sync_root`, tart
        /// parity) that `run_detached` materializes via `Copy-VMFile`. The
        /// last argument is always the VM name (appended by the caller).
        fn build_run_args(
            &self,
            gui: bool,
            os: &str,
            _rosetta: &str,
            mounts: &[crate::state::Mount],
            vm_sync_root: &Path,
        ) -> Vec<String> {
            let mut args = Vec::new();
            if gui {
                args.push(VMCONNECT_ARG.to_string());
            }
            for m in mounts {
                if m.host.is_empty() {
                    continue;
                }
                let source = if m.has_flag("sanitize") {
                    vm_sync_root.join(&m.alias).to_string_lossy().to_string()
                } else {
                    m.host.clone()
                };
                args.push(push_mount_arg(&m.alias, &source, os));
            }
            args
        }

        /// The human-readable command line about to be started (`up` echoes it).
        fn describe_run(&self, _cfg: &Config, args: &[String]) -> String {
            let gui = args.iter().any(|a| a == VMCONNECT_ARG);
            let name = args.last().map(String::as_str).unwrap_or_default();
            let pushes = args
                .iter()
                .filter(|a| a.starts_with(PUSH_MOUNT_ARG))
                .count();
            let mut line = if gui {
                format!("Start-VM {name}; vmconnect localhost {name} (Hyper-V Enhanced Session)")
            } else {
                format!("Start-VM {name} (Hyper-V)")
            };
            if pushes > 0 {
                line.push_str(&format!(
                    "; Copy-VMFile push of {pushes} mount(s) (host_mounts = limited: one-way snapshot)"
                ));
            }
            line
        }
    }

    impl HyperVBackend {
        /// Push-copy the mounts encoded in the run args (A2.3, `host_mounts
        /// = limited`): for every `--push-mount` marker, enable the guest
        /// copy channel and copy each regular file of the mount directory
        /// into the guest with `Copy-VMFile` — one bounded script per
        /// [`PUSH_FILES_PER_SCRIPT`] chunk. Any failure aborts the start
        /// (fail-closed); guest→host sync-back has no path here by design.
        fn push_mounts(&self, cfg: &Config, name: &str, args: &[String]) -> Result<()> {
            for arg in args.iter().filter(|a| a.starts_with(PUSH_MOUNT_ARG)) {
                let mount = parse_push_mount_arg(arg)?;
                if !mount.source.is_dir() {
                    bail!(
                        "mount '{alias}': the source {source} does not exist or is not a \
                         directory — sanitized copies are built before the push; run \
                         `vmcrate sync {name}` to (re)build them",
                        alias = mount.alias,
                        source = mount.source.display(),
                    );
                }
                let files = collect_push_files(&mount.source)?;
                let root = guest_push_root(mount.guest)?;
                for chunk in files.chunks(PUSH_FILES_PER_SCRIPT) {
                    let pairs: Vec<(String, String)> = chunk
                        .iter()
                        .map(|(path, rel)| {
                            (
                                path.to_string_lossy().to_string(),
                                push_destination(root, &mount.alias, rel, mount.guest),
                            )
                        })
                        .collect();
                    let refs: Vec<(&str, &str)> = pairs
                        .iter()
                        .map(|(s, d)| (s.as_str(), d.as_str()))
                        .collect();
                    let out = ps(
                        cfg,
                        &push_script(name, &refs),
                        MUTATE_TIMEOUT,
                        "hyper-v mount push",
                    )?;
                    if !out.status.success() {
                        let err = String::from_utf8_lossy(&out.stderr);
                        bail!(
                            "Copy-VMFile push of mount '{alias}' into VM '{name}' failed \
                             ({status}): {err} — the guest needs the 'Guest Service Interface' \
                             integration service and a booted guest OS; the VM may still be \
                             running: vmcrate stop {name}",
                            alias = mount.alias,
                            status = out.status,
                            err = err.trim()
                        );
                    }
                }
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn ps_quote_escapes_embedded_single_quotes() {
            assert_eq!(ps_quote("plain"), "'plain'");
            assert_eq!(ps_quote("it's"), "'it''s'");
            assert_eq!(ps_quote(""), "''");
            assert_eq!(ps_quote("a''b"), "'a''''b'");
        }

        #[test]
        fn instance_name_validation_rejects_paths_and_wildcards() {
            for bad in [
                "", ".", "..", "a/b", "a\\b", "a\0b", "a*b", "a?b", "a[b", "a]b",
            ] {
                assert!(
                    validate_instance_name(bad).is_err(),
                    "'{bad}' must be rejected"
                );
            }
            for good in ["sandbox-dev", "vm_1", "x.y"] {
                assert!(
                    validate_instance_name(good).is_ok(),
                    "'{good}' must be accepted"
                );
            }
        }

        #[test]
        fn state_parser_distinguishes_running_stopped_and_absent() {
            assert_eq!(
                parse_state_checked("Running\n", "vm").unwrap().as_deref(),
                Some("running")
            );
            assert_eq!(
                parse_state_checked("Off\n", "vm").unwrap().as_deref(),
                Some("stopped")
            );
            // saved/paused/critical all read as stopped in our vocabulary
            assert_eq!(
                parse_state_checked("Saved\n", "vm").unwrap().as_deref(),
                Some("stopped")
            );
            assert_eq!(parse_state_checked("NotFound\n", "vm").unwrap(), None);
            // malformed output is an error, never a guess
            assert!(parse_state_checked("", "vm").is_err());
            assert!(parse_state_checked("Running\nRunning\n", "vm").is_err());
            assert!(parse_state_checked("some unrelated output", "vm").is_err());
        }

        #[test]
        fn ip_parser_takes_the_first_nonempty_line() {
            assert_eq!(
                parse_ip("192.168.137.2\n"),
                Some("192.168.137.2".to_string())
            );
            assert_eq!(
                parse_ip("\nfe80::1\n192.168.137.2\n"),
                Some("fe80::1".to_string())
            );
            assert_eq!(parse_ip("\n \n"), None);
            assert_eq!(parse_ip(""), None);
        }

        #[test]
        fn resource_values_are_validated_before_any_powershell_runs() {
            assert_eq!(cpu_count(" 4 ").unwrap(), 4);
            assert!(cpu_count("0").is_err());
            assert!(cpu_count("x").is_err());
            assert!(cpu_count("4.5").is_err());
            assert_eq!(memory_bytes("1024").unwrap(), 1024 * 1024 * 1024);
            assert!(memory_bytes("0").is_err());
            assert!(memory_bytes("big").is_err());
            assert_eq!(disk_bytes("60").unwrap(), 60 * 1024 * 1024 * 1024);
            assert!(disk_bytes("0").is_err());
            assert!(disk_bytes("-5").is_err());
            // overflow refuses instead of wrapping
            assert!(memory_bytes("18446744073709551615").is_err());
            assert!(disk_bytes("18446744073709551615").is_err());
        }

        #[test]
        fn run_args_encode_push_mount_markers() {
            let backend = HyperVBackend;
            let plain = crate::state::Mount {
                host: "/h".into(),
                alias: "a".into(),
                flags: "ro".into(),
            };
            // A2.3: mounts are push-copy markers now (`host_mounts = limited`)
            assert_eq!(
                backend.build_run_args(
                    false,
                    "linux",
                    "no",
                    std::slice::from_ref(&plain),
                    Path::new("/sync")
                ),
                vec![push_mount_arg("a", "/h", "linux")]
            );
            // sanitized: the secret-free copy is pushed, never the original
            // (tart parity with the vm_sync_root handling)
            let sanitized = crate::state::Mount {
                host: "/h".into(),
                alias: "sec".into(),
                flags: "sanitize".into(),
            };
            // A UNC-shaped path uses host separators without a drive colon.
            // Drive-letter markers remain a separate unsupported contract.
            #[cfg(windows)]
            let (sync_root, expected_source, expected_marker) = (
                r"\\server\share\sync",
                r"\\server\share\sync\sec",
                r"--push-mount=sec:\\server\share\sync\sec:windows",
            );
            #[cfg(not(windows))]
            let (sync_root, expected_source, expected_marker) =
                ("/sync", "/sync/sec", "--push-mount=sec:/sync/sec:windows");
            let args =
                backend.build_run_args(false, "windows", "no", &[sanitized], Path::new(sync_root));
            assert_eq!(args, vec![expected_marker]);
            let pushed = parse_push_mount_arg(&args[0]).unwrap();
            assert_eq!(pushed.alias, "sec");
            assert_eq!(pushed.source, Path::new(expected_source));
            assert_eq!(pushed.guest, GuestOs::Windows);
            // GUI keeps the viewer marker next to the pushes
            assert_eq!(
                backend.build_run_args(true, "linux", "no", &[plain], Path::new("/sync")),
                vec![
                    VMCONNECT_ARG.to_string(),
                    push_mount_arg("a", "/h", "linux")
                ]
            );
            // empty-host records are skipped like tart skips them
            let empty = crate::state::Mount {
                host: String::new(),
                alias: "x".into(),
                flags: String::new(),
            };
            assert_eq!(
                backend.build_run_args(false, "linux", "no", &[empty], Path::new("/sync")),
                Vec::<String>::new()
            );
        }

        /// The push-marker parser is the guest-destination boundary: malformed
        /// grammar, unknown guest OS, macOS, and unsafe aliases all fail
        /// closed before any PowerShell runs. A colon inside the source path
        /// (a Windows drive letter) splits incorrectly the grammar and must be
        /// refused rather than misread — the mount-spec grammar rejects `:`
        /// in host paths upstream (the same constraint as tart's `--dir`), so
        /// such a marker never arises through the real flow.
        #[test]
        fn push_marker_parsing_is_strict() {
            let ok = parse_push_mount_arg(&push_mount_arg("proj", "/host/proj", "linux")).unwrap();
            assert_eq!(ok.alias, "proj");
            assert_eq!(ok.source, PathBuf::from("/host/proj"));
            assert_eq!(ok.guest, GuestOs::Linux);
            // Windows guests are a push target; macOS guests are not
            assert_eq!(
                parse_push_mount_arg(&push_mount_arg("p", "/h", "windows"))
                    .unwrap()
                    .guest,
                GuestOs::Windows
            );
            assert!(parse_push_mount_arg(&push_mount_arg("p", "/h", "macos")).is_err());
            for bad in [
                "--push-mount=nocolon",
                "--push-mount=:src:linux",
                "--push-mount=a::linux",
                "--push-mount=a:src:",
                "--push-mount=a:src:freebsd",
                "--push-mount=../esc:src:linux",
                "--push-mount=a/b:src:linux",
                "--push-mount=a\\b:src:linux",
                "--push-mount=a:b:c\\d:linux",
                // drive-letter source: the colon is grammar, not path
                "--push-mount=proj:C:\\host\\proj:linux",
                "not-a-marker=a:src:linux",
            ] {
                assert!(
                    parse_push_mount_arg(bad).is_err(),
                    "'{bad}' must be refused"
                );
            }
        }

        /// Guest destinations: Linux under `/mnt/shared/<alias>` (the root the
        /// start flow prints), Windows with backslash separators under
        /// ProgramData.
        #[test]
        fn push_destinations_follow_the_guest_os_shape() {
            assert_eq!(
                push_destination("/mnt/shared", "proj", "a/b.txt", GuestOs::Linux),
                "/mnt/shared/proj/a/b.txt"
            );
            assert_eq!(
                push_destination(
                    r"C:\ProgramData\vmcrate\mounts",
                    "proj",
                    "a/b.txt",
                    GuestOs::Windows
                ),
                r"C:\ProgramData\vmcrate\mounts\proj\a\b.txt"
            );
        }

        /// The push walk: deterministic order, symlinks never followed, the
        /// file budget fails closed instead of silently truncating.
        #[test]
        fn collect_push_files_walks_sorted_skips_symlinks_and_caps() {
            let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            let dir = Path::new(&base).join(format!("vmcrate-hv-push-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("sub")).unwrap();
            fs::write(dir.join("b.txt"), b"b").unwrap();
            fs::write(dir.join("sub/a.txt"), b"a").unwrap();
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(dir.join("b.txt"), dir.join("link.txt")).unwrap();
            }
            let files = collect_push_files(&dir).unwrap();
            let rels: Vec<&str> = files.iter().map(|(_, rel)| rel.as_str()).collect();
            // sorted by relative path; the symlink (when created) is skipped
            assert_eq!(rels, ["b.txt", "sub/a.txt"]);

            // the cap fails closed (513 files > PUSH_MAX_FILES)
            let big = dir.join("big");
            fs::create_dir_all(&big).unwrap();
            for i in 0..=PUSH_MAX_FILES {
                fs::write(big.join(format!("f{i:05}")), b"x").unwrap();
            }
            let err = collect_push_files(&big).unwrap_err().to_string();
            assert!(err.contains("more than 512 files"), "{err}");

            // an unreadable directory fails closed with the offending path
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let locked = dir.join("locked");
                fs::create_dir_all(&locked).unwrap();
                fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
                let err = collect_push_files(&locked).unwrap_err().to_string();
                assert!(err.contains("cannot read the mount directory"), "{err}");
                fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let _ = fs::remove_dir_all(&dir);
        }

        #[test]
        fn run_mode_from_ps_matches_vmconnect_lines_by_full_token() {
            let backend = HyperVBackend;
            let ps = vec![
                "tmux client".to_string(),
                r#""C:\Windows\System32\vmconnect.exe" localhost sandbox-dev"#.to_string(),
            ];
            assert_eq!(
                backend.run_mode_from_ps(&ps, "sandbox-dev"),
                Some(RunMode::Gui)
            );
            // a name that is only a substring of another VM's name must not match
            let ps_near = vec![r#"vmconnect.exe localhost sandbox-dev-other"#.to_string()];
            assert_eq!(
                backend.run_mode_from_ps(&ps_near, "sandbox-dev"),
                Some(RunMode::Headless)
            );
            // running with no viewer line → headless (Start-VM leaves no host process)
            assert_eq!(
                backend.run_mode_from_ps(&["noise".to_string()], "sandbox-dev"),
                Some(RunMode::Headless)
            );
            // an unsafe name is refused before any matching
            assert_eq!(backend.run_mode_from_ps(&ps, "../escape"), None);
        }

        #[test]
        fn describe_run_names_the_real_commands() {
            let backend = HyperVBackend;
            assert_eq!(
                backend.describe_run(&test_cfg(), &["sandbox-dev".to_string()]),
                "Start-VM sandbox-dev (Hyper-V)"
            );
            assert_eq!(
                backend.describe_run(
                    &test_cfg(),
                    &[VMCONNECT_ARG.to_string(), "sandbox-dev".to_string()]
                ),
                "Start-VM sandbox-dev; vmconnect localhost sandbox-dev (Hyper-V Enhanced Session)"
            );
            // A2.3: the push plan is part of the echo (host_mounts = limited)
            assert_eq!(
                backend.describe_run(
                    &test_cfg(),
                    &[
                        push_mount_arg("proj", "/h/proj", "linux"),
                        "sandbox-dev".to_string()
                    ]
                ),
                "Start-VM sandbox-dev (Hyper-V); Copy-VMFile push of 1 mount(s) \
                 (host_mounts = limited: one-way snapshot)"
            );
        }

        /// A full Config without touching the environment (api.rs test_cfg shape).
        fn test_cfg() -> Config {
            Config {
                tart_bin: "tart".into(),
                vetu_bin: "vetu".into(),
                micro_bin: String::new(),
                hyperv_powershell: String::new(),
                hyperv_vmconnect: String::new(),
                backend: BackendKind::HyperV,
                locale: crate::i18n::Locale::default(),
                vm_name_prefix: "sandbox-".into(),
                image_macos: String::new(),
                image_linux: String::new(),
                default_os: "linux".into(),
                default_ssh_user: String::new(),
                default_ssh_password: String::new(),
                default_cpu: "2".into(),
                default_memory_mb: "1024".into(),
                default_disk_gb: "8".into(),
                allowed_mount_roots_raw: String::new(),
                allowed_mount_roots: vec![],
                ip_wait_seconds: 180,
                secret_patterns: vec![],
                secret_policy: crate::config::SecretPolicy::Deny,
                secret_scan_depth: 4,
                ssh_config_sync: false,
                state_dir: PathBuf::new(),
                oauth_raw: BTreeMap::new(),
            }
        }
    }

    /// The PowerShell shim suite: a fake `powershell.exe` that logs every
    /// invocation (argv, one blob per call) and simulates the Hyper-V
    /// cmdlet surface with per-VM state files plus `FAKE_*` failure modes.
    /// Unix-only (the fake is a bash script); on Windows CI the pure parser
    /// tests above cover the module.
    #[cfg(all(test, unix))]
    mod shim_tests {
        use super::super::HYPERV;
        use super::*;
        use crate::testutil::TempDir;
        use std::cell::Cell;
        use std::os::unix::fs::PermissionsExt;
        use std::thread;
        use std::time::Instant;

        /// Setvar/restore around `f`, serialized and reentrant: the
        /// `std::env::set_var` calls are process-global (and unsafe in
        /// edition 2024). The first `with_env` on a thread takes ENV_LOCK;
        /// nested calls (a failure-mode override inside a shim-held scope)
        /// reuse the same critical section, so no other lib test can race
        /// these variables while any scope is open.
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        thread_local! {
            static ENV_DEPTH: Cell<u32> = const { Cell::new(0) };
        }

        /// Restores the saved variables when dropped — including during a
        /// panic unwind. Without this, a test asserting inside a `with_env`
        /// scope would leak its `FAKE_*` failure mode and its
        /// `VMCRATE_HYPERV_POWERSHELL` path into the shared test process and
        /// poison sibling tests (shim failure modes fired for them, doctor
        /// probes saw a PowerShell that does not exist on this host).
        struct EnvRestore(Vec<(String, Option<String>)>);

        impl Drop for EnvRestore {
            fn drop(&mut self) {
                for (k, saved) in &self.0 {
                    // SAFETY: same ENV_LOCK critical section that set them.
                    unsafe {
                        match saved {
                            Some(v) => std::env::set_var(k, v),
                            None => std::env::remove_var(k),
                        }
                    }
                }
            }
        }

        fn with_env<T>(vars: &[(&str, String)], f: impl FnOnce() -> T) -> T {
            let depth = ENV_DEPTH.get();
            // Poison-tolerant on purpose: an asserting test panicking inside
            // its scope must not cascade PoisonErrors over every parallel
            // shim test — the saved-variables restore is self-contained.
            let _guard = (depth == 0).then(|| ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner()));
            // SAFETY: all threads that touch these variables are serialized
            // by ENV_LOCK; nothing else reads them concurrently.
            let saved: Vec<(String, Option<String>)> = vars
                .iter()
                .map(|(k, _)| (k.to_string(), std::env::var(k).ok()))
                .collect();
            for (k, v) in vars {
                // SAFETY: same ENV_LOCK critical section.
                unsafe { std::env::set_var(k, v) };
            }
            ENV_DEPTH.set(depth + 1);
            let restore = EnvRestore(saved);
            let out = f();
            drop(restore);
            ENV_DEPTH.set(depth);
            out
        }

        fn tmpdir(tag: &str) -> TempDir {
            TempDir::new(&std::env::temp_dir(), tag)
        }

        /// A Config with a fresh state dir. The hyperv binary keys are empty
        /// — loader-less Configs fall through to the `VMCRATE_HYPERV_*` env
        /// seam in the adapter, which is how the shims below are injected.
        fn new_cfg(dir: &TempDir) -> Config {
            Config {
                tart_bin: "tart".into(),
                vetu_bin: "vetu".into(),
                micro_bin: String::new(),
                hyperv_powershell: String::new(),
                hyperv_vmconnect: String::new(),
                backend: BackendKind::HyperV,
                locale: crate::i18n::Locale::default(),
                vm_name_prefix: "sandbox-".into(),
                image_macos: String::new(),
                image_linux: String::new(),
                default_os: "linux".into(),
                default_ssh_user: String::new(),
                default_ssh_password: String::new(),
                default_cpu: "2".into(),
                default_memory_mb: "1024".into(),
                default_disk_gb: "8".into(),
                allowed_mount_roots_raw: String::new(),
                allowed_mount_roots: vec![],
                ip_wait_seconds: 180,
                secret_patterns: vec![],
                secret_policy: crate::config::SecretPolicy::Deny,
                secret_scan_depth: 4,
                ssh_config_sync: false,
                state_dir: dir.path().join("state"),
                oauth_raw: BTreeMap::new(),
            }
        }

        /// The fake PowerShell: logs argv into `<dir>/fake/powershell-calls.log`
        /// and models the Hyper-V surface. State files
        /// `<dir>/fake/state.<name>` hold `Running`/`Off`; a missing file is
        /// `NotFound` (a VM Hyper-V does not know). FAKE_* modes:
        /// `FAKE_HYPERV_EXIT` (generic failure), `FAKE_HYPERV_PROBE`
        /// (off|nocmdlet for the require probe), `FAKE_HYPERV_NEWVHD=absent`
        /// (simulate a missing New-VHD module → full-copy clone branch),
        /// `FAKE_HYPERV_RESIZE=missing` (simulate a missing Resize-VHD),
        /// `FAKE_HYPERV_GUESTSERVICE=absent` (the Guest Service Interface
        /// integration service cannot be enabled → push scripts exit 53),
        /// `FAKE_HYPERV_COPY=error` (Copy-VMFile keeps failing → push
        /// scripts exit 51 — the guest never accepts the copy).
        fn fake_powershell(dir: &Path) -> PathBuf {
            let fake = dir.join("fake");
            fs::create_dir_all(&fake).unwrap();
            let fake_display = fake.to_string_lossy().replace('\'', r"\'");
            let shim = format!(
                r#"#!/bin/bash
FAKE="{fake_display}"
LOG="$FAKE/powershell-calls.log"
printf '%s\n' "$*" >> "$LOG"
script="$4"
q="'"
name=$(printf '%s' "$script" | sed -n "s/.*-Name ${{q}}\\([^${{q}}]*\\)${{q}}.*/\\1/p" | head -n1)
[ -z "$name" ] && name=$(printf '%s' "$script" | sed -n "s/.*-VMName ${{q}}\\([^${{q}}]*\\)${{q}}.*/\\1/p" | head -n1)
[ -n "${{FAKE_HYPERV_EXIT:-}}" ] && {{ echo "fake powershell failure" >&2; exit "$FAKE_HYPERV_EXIT"; }}
case "$script" in
  *Get-WindowsOptionalFeature*)
    case "${{FAKE_HYPERV_PROBE:-ok}}" in
      off) exit 21 ;;
      nocmdlet) exit 22 ;;
    esac
    echo ok; exit 0 ;;
  *PSVersionTable*) echo "PowerShell 5.1-fake"; exit 0 ;;
esac
state_of() {{ if [ -f "$FAKE/state.$1" ]; then cat "$FAKE/state.$1"; else echo NotFound; fi; }}
case "$script" in
  *"Get-VM -Name"*)
    s=$(state_of "$name")
    if [ "$s" = "NotFound" ]; then echo NotFound; else echo "$s"; fi
    exit 0 ;;
  *"New-VHD -ParentPath"*)
    if [ "${{FAKE_HYPERV_NEWVHD:-ok}}" = "absent" ]; then
      echo copy > "$FAKE/clone-branch"
    else
      echo diff > "$FAKE/clone-branch"
    fi
    echo Off > "$FAKE/state.$name"
    exit 0 ;;
  *Resize-VHD*)
    [ "${{FAKE_HYPERV_RESIZE:-ok}}" = "missing" ] && exit 44
    exit 0 ;;
  *"Get-VMNetworkAdapter"*)
    s=$(state_of "$name")
    if [ "$s" = "Running" ] && [ -f "$FAKE/ip.$name" ]; then cat "$FAKE/ip.$name"; fi
    exit 0 ;;
  *"Enable-VMIntegrationService"*)
    # the A2.3 mount push script: the copy channel must open, then every
    # Copy-VMFile must land — failure modes model a guest that refuses both
    [ "${{FAKE_HYPERV_GUESTSERVICE:-ok}}" = "absent" ] && {{ echo "fake: Enable-VMIntegrationService failed" >&2; exit 53; }}
    [ "${{FAKE_HYPERV_COPY:-ok}}" = "error" ] && {{ echo "fake: Copy-VMFile failed" >&2; exit 51; }}
    exit 0 ;;
  *"Start-VM -Name"*) echo Running > "$FAKE/state.$name"; exit 0 ;;
  *"Stop-VM -Name"*) echo Off > "$FAKE/state.$name"; exit 0 ;;
  *"Remove-VM -Name"*)
    # real Hyper-V refuses to remove an unknown VM — mirror that
    if [ -f "$FAKE/state.$name" ]; then rm -f "$FAKE/state.$name"; exit 0; fi
    echo "fake powershell: no such VM: $name" >&2
    exit 12 ;;
esac
exit 0
"#
            );
            let bin = dir.join("powershell");
            fs::write(&bin, shim).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            bin
        }

        /// The fake vmconnect viewer: logs its argv and exits.
        fn fake_vmconnect(dir: &Path) -> PathBuf {
            let fake = dir.join("fake");
            fs::create_dir_all(&fake).unwrap();
            let log = fake.join("vmconnect-calls.log");
            let shim = format!(
                "#!/bin/bash\nprintf 'vmconnect %s\\n' \"$*\" >> '{}'\nexit 0\n",
                log.display()
            );
            let bin = dir.join("vmconnect");
            fs::write(&bin, shim).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            bin
        }

        /// A local "parent disk" image for clone tests.
        fn parent_disk(dir: &TempDir) -> PathBuf {
            let disk = dir.path().join("base.vhdx");
            fs::write(&disk, b"VHDX-BYTES").unwrap();
            disk
        }

        fn calls_log(dir: &TempDir) -> String {
            fs::read_to_string(dir.path().join("fake/powershell-calls.log")).unwrap_or_default()
        }

        /// Poll until the log contains `needle` (detached children write a
        /// few ms after spawn — bounded so a broken shim cannot hang a test).
        fn wait_for_log(dir: &TempDir, needle: &str) -> String {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut log = String::new();
            while Instant::now() < deadline {
                log = calls_log(dir);
                if log.contains(needle) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            log
        }

        /// Reap a detached child spawned by run_detached (this test process
        /// is its parent — a zombie still answers kill(0)).
        fn reap(pid: u32) {
            let mut status = 0;
            let reaped = unsafe { libc::waitpid(pid as i32, &mut status, 0) };
            assert_eq!(reaped, pid as i32, "the detached child must have exited");
        }

        fn vm_conf(cfg: &Config, name: &str) -> PathBuf {
            instance_dir(cfg, name).join(INSTANCE_FILE)
        }

        #[test]
        fn require_probes_feature_and_cmdlet_with_actionable_errors() {
            let dir = tmpdir("hv-require");
            let shim = fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;

            // a missing PowerShell binary fails closed without spawning
            let missing = dir.path().join("no-such-powershell");
            with_env(
                &[(POWERSHELL_ENV, missing.to_string_lossy().into_owned())],
                || {
                    let err = backend.require(&cfg).unwrap_err().to_string();
                    assert!(err.contains("PowerShell"), "{err}");
                    assert!(err.contains("not found"), "{err}");
                    assert!(!calls_log(&dir).contains("Get-WindowsOptionalFeature"));
                },
            );

            // the happy probe: feature enabled + Get-VM present
            with_env(
                &[(POWERSHELL_ENV, shim.to_string_lossy().into_owned())],
                || {
                    backend.require(&cfg).unwrap();
                    let log = calls_log(&dir);
                    assert!(log.contains("Get-WindowsOptionalFeature"), "{log}");
                    assert!(log.contains("Microsoft-Hyper-V-All"), "{log}");
                    assert!(log.contains("Get-Command Get-VM"), "{log}");
                    // version rides the same shim
                    assert_eq!(backend.version(&cfg), "PowerShell 5.1-fake");
                },
            );

            // feature off → exit 21, actionable message
            with_env(
                &[
                    (POWERSHELL_ENV, shim.to_string_lossy().into_owned()),
                    ("FAKE_HYPERV_PROBE", "off".to_string()),
                ],
                || {
                    let err = backend.require(&cfg).unwrap_err().to_string();
                    assert!(err.contains("Hyper-V feature is not enabled"), "{err}");
                    assert!(err.contains("Enable-WindowsOptionalFeature"), "{err}");
                },
            );

            // management tools missing → exit 22
            with_env(
                &[
                    (POWERSHELL_ENV, shim.to_string_lossy().into_owned()),
                    ("FAKE_HYPERV_PROBE", "nocmdlet".to_string()),
                ],
                || {
                    let err = backend.require(&cfg).unwrap_err().to_string();
                    assert!(err.contains("PowerShell module is missing"), "{err}");
                    assert!(err.contains("Get-VM"), "{err}");
                },
            );
        }

        /// A2.6: the `HYPERV_POWERSHELL` / `HYPERV_VMCONNECT` config keys drive
        /// the adapter — a config-carried binary wins even when the env fallback
        /// points at a missing file, and with the config keys unset the env seam
        /// still drives the adapter (the A2.2 override behavior, preserved).
        #[test]
        fn binaries_follow_the_config_keys_with_env_as_the_fallback() {
            let dir = tmpdir("hv-cfg-bin");
            let shim = fake_powershell(dir.path());
            let viewer = fake_vmconnect(dir.path());
            let mut cfg = new_cfg(&dir);
            cfg.hyperv_powershell = shim.to_string_lossy().into_owned();
            cfg.hyperv_vmconnect = viewer.to_string_lossy().into_owned();
            let missing = dir.path().join("no-such-bin");
            let backend = &HYPERV;

            // Both env seams point at a nonexistent binary: the config keys must
            // carry the require probe, the start runner and the GUI viewer.
            with_env(
                &[
                    (POWERSHELL_ENV, missing.to_string_lossy().into_owned()),
                    (VMCONNECT_ENV, missing.to_string_lossy().into_owned()),
                ],
                || {
                    backend.require(&cfg).unwrap();
                    let log = calls_log(&dir);
                    assert!(log.contains("Get-WindowsOptionalFeature"), "{log}");

                    let name = "vm-cfg";
                    backend
                        .clone(&cfg, parent_disk(&dir).to_str().unwrap(), name)
                        .unwrap();
                    let mut args =
                        backend.build_run_args(true, "linux", "no", &[], Path::new("/s"));
                    args.push(name.to_string());
                    let pid = backend
                        .run_detached(&cfg, &args, &dir.path().join("cfg.log"))
                        .expect("config-carried binaries must drive the GUI start");
                    let log = wait_for_log(&dir, "Start-VM -Name 'vm-cfg'");
                    assert!(log.contains("Start-VM -Name 'vm-cfg'"), "{log}");
                    let viewer_log_path = dir.path().join("fake/vmconnect-calls.log");
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut viewer_log = String::new();
                    while Instant::now() < deadline {
                        viewer_log = fs::read_to_string(&viewer_log_path).unwrap_or_default();
                        if viewer_log.contains("vm-cfg") {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                    assert!(viewer_log.contains("localhost"), "{viewer_log}");
                    assert!(viewer_log.contains("vm-cfg"), "{viewer_log}");
                    reap(pid);
                },
            );

            // Config keys unset → the raw env seam still drives the adapter.
            let cfg_env = new_cfg(&dir);
            assert!(cfg_env.hyperv_powershell.is_empty());
            with_env(
                &[(POWERSHELL_ENV, shim.to_string_lossy().into_owned())],
                || {
                    backend.require(&cfg_env).unwrap();
                    assert!(calls_log(&dir).contains("Get-Command Get-VM"));
                },
            );
        }

        #[test]
        fn clone_materializes_a_differencing_disk_and_the_registry() {
            let dir = tmpdir("hv-clone");
            let shim = fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            let disk = parent_disk(&dir);

            with_env(
                &[(POWERSHELL_ENV, shim.to_string_lossy().into_owned())],
                || {
                    backend.clone(&cfg, disk.to_str().unwrap(), "vm-a").unwrap();

                    // the PowerShell contract: differencing disk + New-VM
                    let log = calls_log(&dir);
                    assert!(log.contains("New-VHD -ParentPath"), "{log}");
                    assert!(log.contains("-Differencing"), "{log}");
                    assert!(log.contains("New-VM -Name 'vm-a'"), "{log}");
                    assert!(
                        log.contains("-MemoryStartupBytes 1073741824"),
                        "1024 MiB must reach New-VM as bytes: {log}"
                    );
                    assert!(
                        log.contains(&format!(
                            "$diff = '{}'",
                            instance_dir(&cfg, "vm-a").join(DISK_FILE).display()
                        )),
                        "{log}"
                    );
                    assert!(log.contains("-VHDPath $diff"), "{log}");
                    // the shim took the differencing branch
                    let branch = fs::read_to_string(dir.path().join("fake/clone-branch")).unwrap();
                    assert_eq!(branch.trim(), "diff");

                    // the registry marker records the layout
                    let inst = read_instance(&cfg, "vm-a").unwrap();
                    assert_eq!(inst["BASE_IMAGE"], disk.to_string_lossy());
                    assert_eq!(inst["PARENT_DISK"], disk.to_string_lossy());
                    assert_eq!(
                        inst["DISK"],
                        instance_dir(&cfg, "vm-a").join(DISK_FILE).to_string_lossy()
                    );
                    assert_eq!(inst["CPU"], "2");
                    assert_eq!(inst["MEMORY_MB"], "1024");

                    // the registry sees the VM; Get-VM reports it stopped
                    assert_eq!(backend.list(&cfg).unwrap(), ["vm-a"]);
                    assert!(backend.exists(&cfg, "vm-a").unwrap());
                    assert!(!backend.exists(&cfg, "vm-b").unwrap());
                    assert_eq!(
                        backend.state_checked(&cfg, "vm-a").unwrap().as_deref(),
                        Some("stopped")
                    );
                    assert_eq!(backend.state_checked(&cfg, "vm-b").unwrap(), None);

                    // cloning over an existing name fails closed
                    let err = backend
                        .clone(&cfg, disk.to_str().unwrap(), "vm-a")
                        .unwrap_err()
                        .to_string();
                    assert!(err.contains("already exists"), "{err}");
                },
            );
        }

        #[test]
        fn clone_falls_back_to_a_full_copy_without_the_newvhd_module() {
            let dir = tmpdir("hv-clone-copy");
            let shim = fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            let disk = parent_disk(&dir);

            with_env(
                &[
                    (POWERSHELL_ENV, shim.to_string_lossy().into_owned()),
                    ("FAKE_HYPERV_NEWVHD", "absent".to_string()),
                ],
                || {
                    backend
                        .clone(&cfg, disk.to_str().unwrap(), "vm-copy")
                        .unwrap();
                    let branch = fs::read_to_string(dir.path().join("fake/clone-branch")).unwrap();
                    assert_eq!(branch.trim(), "copy");
                    let log = calls_log(&dir);
                    assert!(log.contains("Copy-Item -LiteralPath"), "{log}");
                    assert!(backend.exists(&cfg, "vm-copy").unwrap());
                },
            );
        }

        #[test]
        fn clone_fails_closed_on_bad_images_and_names() {
            let dir = tmpdir("hv-clone-fail");
            let shim = fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;

            with_env(
                &[(POWERSHELL_ENV, shim.to_string_lossy().into_owned())],
                || {
                    // not a disk file
                    let err = backend
                        .clone(&cfg, "ghcr.io/x/img:latest", "vm-x")
                        .unwrap_err()
                        .to_string();
                    assert!(err.contains("local VHDX/VHD parent disks"), "{err}");
                    assert!(
                        err.contains("no verified remote image download path"),
                        "{err}"
                    );
                    // a file with the wrong extension
                    let not_disk = dir.path().join("base.img");
                    fs::write(&not_disk, b"not-a-disk").unwrap();
                    let err = backend
                        .clone(&cfg, not_disk.to_str().unwrap(), "vm-x")
                        .unwrap_err()
                        .to_string();
                    assert!(err.contains("local VHDX/VHD parent disks"), "{err}");
                    // a missing disk file
                    let err = backend
                        .clone(&cfg, dir.path().join("gone.vhdx").to_str().unwrap(), "vm-x")
                        .unwrap_err()
                        .to_string();
                    assert!(err.contains("local VHDX/VHD parent disks"), "{err}");
                    // unsafe names never reach PowerShell nor the registry
                    for bad in ["../escape", "a*b", "a/b", ""] {
                        let err = backend
                            .clone(&cfg, dir.path().join("base.vhdx").to_str().unwrap(), bad)
                            .unwrap_err()
                            .to_string();
                        assert!(err.contains("not a safe Hyper-V instance name"), "{err}");
                    }
                    // a failing New-VM surfaces the PowerShell error
                    let disk = parent_disk(&dir);
                    with_err_exit(&dir, 3, || {
                        let err = backend
                            .clone(&cfg, disk.to_str().unwrap(), "vm-x")
                            .unwrap_err()
                            .to_string();
                        assert!(err.contains("hyper-v clone"), "{err}");
                        assert!(err.contains("fake powershell failure"), "{err}");
                    });
                    assert!(
                        !backend.exists(&cfg, "vm-x").unwrap(),
                        "a failed clone must not leave a registry marker"
                    );
                },
            );
        }

        /// Run `f` with FAKE_HYPERV_EXIT=<code> (generic shim failure).
        fn with_err_exit<T>(dir: &TempDir, code: i32, f: impl FnOnce() -> T) -> T {
            let shim = dir.path().join("powershell");
            with_env(
                &[
                    (POWERSHELL_ENV, shim.to_string_lossy().into_owned()),
                    ("FAKE_HYPERV_EXIT", code.to_string()),
                ],
                f,
            )
        }

        fn with_shim<T>(dir: &TempDir, f: impl FnOnce() -> T) -> T {
            let shim = dir.path().join("powershell");
            with_env(&[(POWERSHELL_ENV, shim.to_string_lossy().into_owned())], f)
        }

        #[test]
        fn state_running_and_ip_track_the_getvm_lifecycle() {
            let dir = tmpdir("hv-state");
            fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            with_shim(&dir, || {
                backend
                    .clone(&cfg, parent_disk(&dir).to_str().unwrap(), "vm-live")
                    .unwrap();
                let name = "vm-live";

                // running: the shim holds Running → ip flows
                fs::write(dir.path().join("fake/state.vm-live"), "Running").unwrap();
                assert!(backend.running(&cfg, name));
                assert_eq!(
                    backend.state_checked(&cfg, name).unwrap().as_deref(),
                    Some("running")
                );
                assert_eq!(
                    backend
                        .state_checked_timeout(&cfg, name, Duration::from_secs(5))
                        .unwrap()
                        .as_deref(),
                    Some("running")
                );
                fs::write(dir.path().join("fake/ip.vm-live"), "192.168.137.2").unwrap();
                assert_eq!(backend.ip(&cfg, name).as_deref(), Some("192.168.137.2"));
                assert_eq!(
                    backend.require_running(&cfg, name).unwrap(),
                    "192.168.137.2"
                );
                let log = calls_log(&dir);
                assert!(
                    log.contains("Get-VMNetworkAdapter -VMName 'vm-live'"),
                    "{log}"
                );

                // running without an IP yet
                fs::remove_file(dir.path().join("fake/ip.vm-live")).unwrap();
                let err = backend.require_running(&cfg, name).unwrap_err().to_string();
                assert!(err.contains("no IP yet"), "{err}");

                // stopped: the canonical hint
                fs::write(dir.path().join("fake/state.vm-live"), "Off").unwrap();
                assert!(!backend.running(&cfg, name));
                let err = backend.require_running(&cfg, name).unwrap_err().to_string();
                assert!(err.contains("is not running"), "{err}");
                assert_eq!(backend.ip(&cfg, name), None);

                // a VM deleted out-of-band (NotFound) reads as absent, not stopped
                fs::remove_file(dir.path().join("fake/state.vm-live")).unwrap();
                assert_eq!(backend.state_checked(&cfg, name).unwrap(), None);

                // a PowerShell failure stays visible in the checked path…
                with_err_exit(&dir, 7, || {
                    let err = backend.state_checked(&cfg, name).unwrap_err().to_string();
                    assert!(err.contains("Get-VM failed"), "{err}");
                    assert!(err.contains("vm-live"), "{err}");
                });
                // …and collapses to None only in the best-effort path
                with_err_exit(&dir, 7, || {
                    assert_eq!(backend.state(&cfg, name), None);
                    assert!(!backend.running(&cfg, name));
                    assert_eq!(backend.ip(&cfg, name), None);
                });

                // a VM without a registry marker never spawns PowerShell
                let before = calls_log(&dir).len();
                assert_eq!(
                    backend.state_checked(&cfg, "ghost").unwrap(),
                    None,
                    "registry-less VMs are absent without a Get-VM query"
                );
                assert_eq!(
                    calls_log(&dir).len(),
                    before,
                    "state_checked must short-circuit on the registry"
                );
            });
        }

        #[test]
        fn set_resources_updates_the_vm_and_the_registry() {
            let dir = tmpdir("hv-res");
            fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            with_shim(&dir, || {
                backend
                    .clone(&cfg, parent_disk(&dir).to_str().unwrap(), "vm-res")
                    .unwrap();

                backend
                    .set_resources(&cfg, "vm-res", " 4 ", "2048")
                    .unwrap();
                let log = calls_log(&dir);
                assert!(
                    log.contains(
                        "Set-VM -Name 'vm-res' -ProcessorCount 4 -MemoryStartupBytes \
                         2147483648 -StaticMemory"
                    ),
                    "{log}"
                );
                let inst = read_instance(&cfg, "vm-res").unwrap();
                assert_eq!(inst["CPU"], "4");
                assert_eq!(inst["MEMORY_MB"], "2048");

                for (cpu, mem) in [("0", "512"), ("x", "512"), ("4", "0"), ("4", "4.5")] {
                    assert!(
                        backend.set_resources(&cfg, "vm-res", cpu, mem).is_err(),
                        "{cpu}/{mem} must be refused"
                    );
                }
                // a missing instance fails closed before any PowerShell runs
                assert!(backend.set_resources(&cfg, "ghost", "1", "512").is_err());
                // a failing Set-VM surfaces
                with_err_exit(&dir, 5, || {
                    let err = backend
                        .set_resources(&cfg, "vm-res", "2", "512")
                        .unwrap_err()
                        .to_string();
                    assert!(err.contains("Set-VM failed"), "{err}");
                });
            });
        }

        #[test]
        fn set_disk_size_resizes_only_with_the_cmdlet_present() {
            let dir = tmpdir("hv-disk");
            let shim = fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            with_shim(&dir, || {
                backend
                    .clone(&cfg, parent_disk(&dir).to_str().unwrap(), "vm-d")
                    .unwrap();

                backend.set_disk_size(&cfg, "vm-d", "40").unwrap();
                let log = calls_log(&dir);
                assert!(log.contains("Get-Command Resize-VHD"), "{log}");
                assert!(
                    log.contains(&format!(
                        "Resize-VHD -LiteralPath '{}' -SizeBytes {}",
                        instance_dir(&cfg, "vm-d").join(DISK_FILE).display(),
                        40u64 * 1024 * 1024 * 1024
                    )),
                    "{log}"
                );

                // module missing → the explicit fail-closed contract
                with_env(
                    &[
                        (POWERSHELL_ENV, shim.to_string_lossy().into_owned()),
                        ("FAKE_HYPERV_RESIZE", "missing".to_string()),
                    ],
                    || {
                        let err = backend
                            .set_disk_size(&cfg, "vm-d", "80")
                            .unwrap_err()
                            .to_string();
                        assert!(err.contains("Resize-VHD is not available"), "{err}");
                        assert!(err.contains("Management Tools"), "{err}");
                    },
                );

                // invalid sizes fail closed before PowerShell
                for bad in ["0", "-5", "40GB", ""] {
                    assert!(
                        backend.set_disk_size(&cfg, "vm-d", bad).is_err(),
                        "'{bad}' must be refused"
                    );
                }
                // a missing registry disk fails closed
                let mut no_disk = read_instance(&cfg, "vm-d").unwrap();
                no_disk.remove("DISK");
                crate::fsx::write_atomic(&vm_conf(&cfg, "vm-d"), &conf_text(&no_disk), 0o600)
                    .unwrap();
                let err = backend
                    .set_disk_size(&cfg, "vm-d", "40")
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("missing DISK"), "{err}");
            });
        }

        #[test]
        fn run_detached_headless_spawns_startvm_detached() {
            let dir = tmpdir("hv-run");
            fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            with_shim(&dir, || {
                let name = "vm-run";
                backend
                    .clone(&cfg, parent_disk(&dir).to_str().unwrap(), name)
                    .unwrap();

                let pid = backend
                    .run_detached(&cfg, &[name.to_string()], &dir.path().join("run.log"))
                    .expect("run_detached must spawn the Start-VM runner");
                assert!(pid > 0);

                // the detached runner carries the Start-VM contract and flips
                // the shim state a few ms later — poll until Get-VM agrees
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline
                    && backend.state_checked(&cfg, name).ok().flatten().as_deref()
                        != Some("running")
                {
                    thread::sleep(Duration::from_millis(20));
                }
                let log = calls_log(&dir);
                assert!(log.contains("Start-VM -Name 'vm-run'"), "{log}");
                // the shim records the VM as running
                assert_eq!(
                    backend.state_checked(&cfg, name).unwrap().as_deref(),
                    Some("running")
                );
                reap(pid);

                // a second start is refused while the VM runs
                let err = backend
                    .run_detached(&cfg, &[name.to_string()], &dir.path().join("run.log"))
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("already running"), "{err}");

                // an unregistered VM fails closed
                let err = backend
                    .run_detached(&cfg, &["ghost".to_string()], &dir.path().join("u.log"))
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("not a Hyper-V instance"), "{err}");
            });
        }

        #[test]
        fn run_detached_gui_spawns_the_vmconnect_viewer() {
            let dir = tmpdir("hv-gui");
            let shim = fake_powershell(dir.path());
            let viewer = fake_vmconnect(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            with_env(
                &[
                    (POWERSHELL_ENV, shim.to_string_lossy().into_owned()),
                    (VMCONNECT_ENV, viewer.to_string_lossy().into_owned()),
                ],
                || {
                    let name = "vm-gui";
                    backend
                        .clone(&cfg, parent_disk(&dir).to_str().unwrap(), name)
                        .unwrap();

                    let mut run_args =
                        backend.build_run_args(true, "windows", "no", &[], Path::new("/s"));
                    run_args.push(name.to_string());
                    let pid = backend
                        .run_detached(&cfg, &run_args, &dir.path().join("gui.log"))
                        .expect("GUI start must spawn the viewer");
                    assert!(pid > 0);

                    // Start-VM ran, and the viewer got localhost + the VM name
                    let log = wait_for_log(&dir, "Start-VM -Name 'vm-gui'");
                    assert!(log.contains("Start-VM -Name 'vm-gui'"), "{log}");
                    // the viewer log lands a few ms after spawn — poll it too
                    let viewer_log_path = dir.path().join("fake/vmconnect-calls.log");
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut viewer_log = String::new();
                    while Instant::now() < deadline {
                        viewer_log = fs::read_to_string(&viewer_log_path).unwrap_or_default();
                        if viewer_log.contains("vm-gui") {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                    assert!(viewer_log.contains("localhost"), "{viewer_log}");
                    assert!(viewer_log.contains("vm-gui"), "{viewer_log}");
                    reap(pid);

                    // a missing viewer binary fails closed with the pointer
                    let missing = dir.path().join("no-such-vmconnect");
                    with_env(
                        &[(VMCONNECT_ENV, missing.to_string_lossy().into_owned())],
                        || {
                            fs::write(dir.path().join("fake/state.vm-gui"), "Off").unwrap();
                            let err = backend
                                .run_detached(
                                    &cfg,
                                    &[VMCONNECT_ARG.to_string(), name.to_string()],
                                    &dir.path().join("gui.log"),
                                )
                                .unwrap_err()
                                .to_string();
                            assert!(err.contains("vmconnect.exe not found"), "{err}");
                            assert!(err.contains("Enhanced Session"), "{err}");
                        },
                    );
                },
            );
        }

        #[test]
        fn stop_and_delete_drive_the_powershell_teardown() {
            let dir = tmpdir("hv-teardown");
            fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            with_shim(&dir, || {
                let name = "vm-del";
                backend
                    .clone(&cfg, parent_disk(&dir).to_str().unwrap(), name)
                    .unwrap();
                fs::write(dir.path().join("fake/state.vm-del"), "Running").unwrap();

                // best-effort stop is quiet even when PowerShell fails
                with_err_exit(&dir, 9, || backend.stop(&cfg, name));
                // checked stop drives Stop-VM -Force and the shim records Off
                with_shim(&dir, || {
                    backend
                        .stop_checked(&cfg, name, Duration::from_secs(10))
                        .unwrap();
                });
                let log = calls_log(&dir);
                assert!(log.contains("Stop-VM -Name 'vm-del' -Force"), "{log}");
                assert_eq!(
                    backend.state_checked(&cfg, name).unwrap().as_deref(),
                    Some("stopped")
                );
                // a failing checked stop surfaces
                with_err_exit(&dir, 9, || {
                    let err = backend
                        .stop_checked(&cfg, name, Duration::from_secs(5))
                        .unwrap_err()
                        .to_string();
                    assert!(err.contains("Stop-VM failed"), "{err}");
                });

                // checked delete drives Remove-VM -Force and removes the dir
                backend
                    .delete_checked_timeout(&cfg, name, Duration::from_secs(10))
                    .unwrap();
                let log = calls_log(&dir);
                assert!(log.contains("Remove-VM -Name 'vm-del' -Force"), "{log}");
                assert!(!instance_dir(&cfg, name).exists());
                assert_eq!(backend.state_checked(&cfg, name).unwrap(), None);
                assert_eq!(backend.list(&cfg).unwrap(), Vec::<String>::new());

                // best-effort delete on a missing instance is a no-op
                backend.delete(&cfg, name);
                // checked delete of a missing instance fails closed
                let err = backend
                    .delete_checked_timeout(&cfg, name, Duration::from_secs(1))
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("Remove-VM failed"), "{err}");
                // unsafe names never reach PowerShell
                for bad in ["../escape", "a*b"] {
                    assert!(
                        backend
                            .delete_checked_timeout(&cfg, bad, Duration::from_secs(1))
                            .is_err()
                    );
                }
            });
        }

        #[test]
        fn list_reports_an_empty_registry_without_a_state_dir() {
            let dir = tmpdir("hv-list-empty");
            let cfg = new_cfg(&dir);
            assert_eq!(HYPERV.list(&cfg).unwrap(), Vec::<String>::new());
        }

        #[test]
        fn pull_accepts_local_disks_and_refuses_remote_refs() {
            let dir = tmpdir("hv-pull");
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            let disk = parent_disk(&dir);
            backend.pull(&cfg, disk.to_str().unwrap()).unwrap();
            let err = backend
                .pull(&cfg, "ghcr.io/x/img:latest")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("no verified remote image download path"),
                "{err}"
            );
        }

        /// A start with mounts pushes each mount into the guest via
        /// `Enable-VMIntegrationService` + `Copy-VMFile` (A2.3, `host_mounts
        /// = limited`): plain mounts push the host directory, sanitized
        /// mounts push the secret-free copy under the sync root, symlinks
        /// never travel, and destinations land under the Linux push root.
        #[test]
        fn start_pushes_mount_copies_into_the_guest() {
            let dir = tmpdir("hv-push");
            fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            with_shim(&dir, || {
                let name = "vm-push";
                backend
                    .clone(&cfg, parent_disk(&dir).to_str().unwrap(), name)
                    .unwrap();

                // host mount content: two regular files (one nested), one
                // symlink (never followed), one empty dir (materializes
                // nothing)
                let host = dir.path().join("mount-src/proj");
                fs::create_dir_all(host.join("nested")).unwrap();
                fs::write(host.join("readme.md"), b"hello").unwrap();
                fs::write(host.join("nested/app.conf"), b"k=v").unwrap();
                std::os::unix::fs::symlink(host.join("readme.md"), host.join("leak.txt")).unwrap();

                // a sanitized mount whose secret-free copy the start flow
                // builds before the push (start.rs runs sanitize::sync_mount
                // ahead of build_run_args)
                let sync_root = dir.path().join("sync-root");
                let sanitized_copy = sync_root.join(name).join("sec");
                fs::create_dir_all(&sanitized_copy).unwrap();
                fs::write(sanitized_copy.join("data.txt"), b"safe").unwrap();

                let mounts = vec![
                    crate::state::Mount {
                        host: host.to_string_lossy().to_string(),
                        alias: "proj".into(),
                        flags: String::new(),
                    },
                    crate::state::Mount {
                        host: host.to_string_lossy().to_string(),
                        alias: "sec".into(),
                        flags: "sanitize".into(),
                    },
                ];
                let mut args =
                    backend.build_run_args(false, "linux", "no", &mounts, &sync_root.join(name));
                args.push(name.to_string());
                let pid = backend
                    .run_detached(&cfg, &args, &dir.path().join("run.log"))
                    .expect("a start with mounts must push them");

                // the detached Start-VM runner lands within ms; poll like the
                // headless start test so the log is complete before asserting
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline
                    && backend.state_checked(&cfg, name).ok().flatten().as_deref()
                        != Some("running")
                {
                    thread::sleep(Duration::from_millis(20));
                }
                let log = calls_log(&dir);
                assert!(log.contains("Start-VM -Name 'vm-push'"), "{log}");
                // the copy channel opens for the VM (the whole script is
                // logged verbatim, one blob per invocation)
                assert!(
                    log.contains(
                        "Enable-VMIntegrationService -VMName 'vm-push' -Name 'Guest Service \
                         Interface'"
                    ),
                    "{log}"
                );
                // plain mount: every regular file under the Linux push root
                assert!(
                    log.contains(&format!("-Source '{}'", host.join("readme.md").display())),
                    "{log}"
                );
                assert!(
                    log.contains(
                        "-Destination '/mnt/shared/proj/readme.md' -CreateFullPath -Force"
                    ),
                    "{log}"
                );
                assert!(
                    log.contains("-Destination '/mnt/shared/proj/nested/app.conf'"),
                    "{log}"
                );
                assert!(log.contains("-FileSource Host"), "{log}");
                // sanitized mount: the secret-free copy travels, not the host
                // original
                assert!(
                    log.contains(&format!(
                        "-Source '{}'",
                        sanitized_copy.join("data.txt").display()
                    )),
                    "{log}"
                );
                assert!(
                    log.contains("-Destination '/mnt/shared/sec/data.txt'"),
                    "{log}"
                );
                assert!(
                    !log.contains("-Destination '/mnt/shared/sec/readme.md'"),
                    "the sanitized host original must not be pushed into the sanitized alias: {log}"
                );
                // the symlinked file never traveled
                assert!(
                    !log.contains("leak.txt"),
                    "symlinks must not be followed: {log}"
                );

                // the VM itself is running and the runner pid is reaped
                assert_eq!(
                    backend.state_checked(&cfg, name).unwrap().as_deref(),
                    Some("running")
                );
                reap(pid);
            });
        }

        /// Push failure honesty: a Copy-VMFile that keeps failing (guest
        /// without the copy service / still booting past the deadline) fails
        /// the start closed with an actionable message, and a failed enable
        /// surfaces the integration-service root cause.
        #[test]
        fn push_failures_fail_the_start_closed_with_actionable_errors() {
            let dir = tmpdir("hv-push-fail");
            let shim = fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            with_shim(&dir, || {
                let host = dir.path().join("mount-src/proj");
                fs::create_dir_all(&host).unwrap();
                fs::write(host.join("f.txt"), b"x").unwrap();

                // One fresh VM per sub-case: a failed start leaves the
                // previously started VM running in the shim (its detached
                // runner flips the state asynchronously), so a shared name
                // would trip the already-running guard of the next start.
                let start = |tag: &str, marker: String, log: &str| -> String {
                    let name = format!("vm-pf-{tag}");
                    backend
                        .clone(&cfg, parent_disk(&dir).to_str().unwrap(), &name)
                        .unwrap();
                    backend
                        .run_detached(&cfg, &[marker, name.clone()], &dir.path().join(log))
                        .unwrap_err()
                        .to_string()
                };

                // Copy-VMFile keeps failing → the start fails, the message
                // names the mount, the copy-service requirement and the stop
                // hint (the VM itself already started — Hyper-V keeps it up)
                with_env(
                    &[
                        (POWERSHELL_ENV, shim.to_string_lossy().into_owned()),
                        ("FAKE_HYPERV_COPY", "error".to_string()),
                    ],
                    || {
                        let err = start(
                            "copy",
                            push_mount_arg("proj", host.to_str().unwrap(), "linux"),
                            "copy.log",
                        );
                        assert!(err.contains("Copy-VMFile push of mount 'proj'"), "{err}");
                        assert!(err.contains("Guest Service Interface"), "{err}");
                        assert!(err.contains("vmcrate stop vm-pf-copy"), "{err}");
                    },
                );

                // the guest copy service cannot be enabled at all → the
                // root-cause PowerShell error surfaces (exit 53 path)
                with_env(
                    &[
                        (POWERSHELL_ENV, shim.to_string_lossy().into_owned()),
                        ("FAKE_HYPERV_GUESTSERVICE", "absent".to_string()),
                    ],
                    || {
                        let err = start(
                            "svc",
                            push_mount_arg("proj", host.to_str().unwrap(), "linux"),
                            "svc.log",
                        );
                        assert!(err.contains("Enable-VMIntegrationService failed"), "{err}");
                        assert!(err.contains("Guest Service Interface"), "{err}");
                    },
                );

                // source drift (the sanitized copy was never built / the dir
                // vanished) fails closed before any push PowerShell runs
                let enables_before = calls_log(&dir)
                    .matches("Enable-VMIntegrationService")
                    .count();
                let err = start(
                    "drift",
                    push_mount_arg("proj", dir.path().join("gone").to_str().unwrap(), "linux"),
                    "drift.log",
                );
                assert!(
                    err.contains("does not exist or is not a directory"),
                    "{err}"
                );
                assert_eq!(
                    calls_log(&dir)
                        .matches("Enable-VMIntegrationService")
                        .count(),
                    enables_before,
                    "no push script may run for a missing source"
                );

                // a malformed marker fails closed with the parse error
                let err = start("bad", "--push-mount=broken-no-os".to_string(), "bad.log");
                assert!(err.contains("push-mount marker"), "{err}");

                // over-budget mounts fail closed before a single copy runs
                let big = dir.path().join("mount-src/big");
                fs::create_dir_all(&big).unwrap();
                for i in 0..=PUSH_MAX_FILES {
                    fs::write(big.join(format!("f{i:05}")), b"x").unwrap();
                }
                let enables_before = calls_log(&dir)
                    .matches("Enable-VMIntegrationService")
                    .count();
                let err = start(
                    "big",
                    push_mount_arg("proj", big.to_str().unwrap(), "linux"),
                    "big.log",
                );
                assert!(err.contains("more than 512 files"), "{err}");
                assert_eq!(
                    calls_log(&dir)
                        .matches("Enable-VMIntegrationService")
                        .count(),
                    enables_before,
                    "no push script may run for an over-budget mount"
                );
            });
        }

        /// An empty mount directory pushes nothing (regular files only —
        /// empty dirs materialize no content) and the start still succeeds.
        #[test]
        fn start_with_an_empty_mount_pushes_nothing() {
            let dir = tmpdir("hv-push-empty");
            fake_powershell(dir.path());
            let cfg = new_cfg(&dir);
            let backend = &HYPERV;
            with_shim(&dir, || {
                let name = "vm-pe";
                backend
                    .clone(&cfg, parent_disk(&dir).to_str().unwrap(), name)
                    .unwrap();
                let host = dir.path().join("mount-src/empty");
                fs::create_dir_all(&host).unwrap();
                let args = vec![
                    push_mount_arg("empty", host.to_str().unwrap(), "linux"),
                    name.to_string(),
                ];
                let pid = backend
                    .run_detached(&cfg, &args, &dir.path().join("run.log"))
                    .expect("an empty mount must not fail the start");
                let log = wait_for_log(&dir, "Start-VM -Name 'vm-pe'");
                assert!(log.contains("Start-VM -Name 'vm-pe'"), "{log}");
                assert!(
                    !log.contains("Enable-VMIntegrationService"),
                    "nothing to copy → no push script: {log}"
                );
                reap(pid);
            });
        }
    }
}

/// The Hyper-V adapter is Windows-only: PowerShell's Hyper-V surface
/// (`Get-VM`/`Start-VM`) does not exist on other hosts, so every operation
/// fails closed there — never degrade silently on a platform the contract
/// does not cover. Production Unix builds compile only this stub; test
/// builds compile the real adapter instead (see [`windows_impl`]).
#[cfg(not(any(windows, test)))]
mod other_impl {
    use super::HyperVBackend;
    use crate::backends::{Backend, BackendKind, RunMode};
    use crate::config::Config;
    use anyhow::Result;
    use std::path::Path;

    fn windows_only<T>() -> Result<T> {
        anyhow::bail!(
            "the 'hyperv' backend requires a Windows host: every operation shells out to \
             powershell.exe (Get-VM/Start-VM) and fails closed everywhere else"
        )
    }

    impl Backend for HyperVBackend {
        fn kind(&self) -> BackendKind {
            BackendKind::HyperV
        }

        fn require(&self, _cfg: &Config) -> Result<()> {
            windows_only()
        }

        fn version(&self, _cfg: &Config) -> String {
            "unavailable".to_string()
        }

        fn list(&self, _cfg: &Config) -> Result<Vec<String>> {
            windows_only()
        }

        fn exists(&self, _cfg: &Config, _name: &str) -> Result<bool> {
            windows_only()
        }

        fn state(&self, _cfg: &Config, _name: &str) -> Option<String> {
            None
        }

        fn state_checked(&self, _cfg: &Config, _name: &str) -> Result<Option<String>> {
            windows_only()
        }

        fn state_checked_timeout(
            &self,
            _cfg: &Config,
            _name: &str,
            _timeout: std::time::Duration,
        ) -> Result<Option<String>> {
            windows_only()
        }

        fn running(&self, _cfg: &Config, _name: &str) -> bool {
            false
        }

        fn ip(&self, _cfg: &Config, _name: &str) -> Option<String> {
            None
        }

        fn require_running(&self, _cfg: &Config, _name: &str) -> Result<String> {
            windows_only()
        }

        fn pull(&self, _cfg: &Config, _image: &str) -> Result<()> {
            windows_only()
        }

        fn clone(&self, _cfg: &Config, _image: &str, _name: &str) -> Result<()> {
            windows_only()
        }

        fn set_resources(
            &self,
            _cfg: &Config,
            _name: &str,
            _cpu: &str,
            _memory: &str,
        ) -> Result<()> {
            windows_only()
        }

        fn set_disk_size(&self, _cfg: &Config, _name: &str, _disk_gb: &str) -> Result<()> {
            windows_only()
        }

        fn stop(&self, _cfg: &Config, _name: &str) {}

        fn stop_checked(
            &self,
            _cfg: &Config,
            _name: &str,
            _timeout: std::time::Duration,
        ) -> Result<()> {
            windows_only()
        }

        fn delete(&self, _cfg: &Config, _name: &str) {}

        fn delete_checked_timeout(
            &self,
            _cfg: &Config,
            _name: &str,
            _timeout: std::time::Duration,
        ) -> Result<()> {
            windows_only()
        }

        fn run_detached(&self, _cfg: &Config, _args: &[String], _log_file: &Path) -> Result<u32> {
            windows_only()
        }

        fn run_mode_from_ps(&self, _ps: &[String], _name: &str) -> Option<RunMode> {
            None
        }

        fn build_run_args(
            &self,
            _gui: bool,
            _os: &str,
            _rosetta: &str,
            _mounts: &[crate::state::Mount],
            _vm_sync_root: &Path,
        ) -> Vec<String> {
            Vec::new()
        }

        fn describe_run(&self, _cfg: &Config, _args: &[String]) -> String {
            "Hyper-V backend is not enabled".to_string()
        }
    }
}
