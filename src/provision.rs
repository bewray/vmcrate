//! Provisioning: idempotent bootstrap steps executed inside the guest.
//!
//! A step is a shell script run through `ssh … /bin/sh -s` with the script on
//! stdin (BatchMode — the SSH key must be installed first). Idempotency lives
//! in markers under `$STATE_DIR/provisioned/<vm>/<NN>-<slug>.done` holding the
//! sha256 of the script: a step with the same content is skipped, `--force`
//! re-runs it. Output lands in `logs/<vm>.provision.log`; a failing step stops
//! the whole run (fail fast) and leaves no marker.
//!
//! Steps receive `VMCRATE_VM_NAME`, `VMCRATE_VM_IP` and `VMCRATE_SECRETS_DIR`
//! in the environment; secrets themselves are read from the guest files
//! (`~/vmcrate-secrets/NAME`) — injecting secret values into the shell preamble
//! would put them into process listings on the guest side.

use crate::config::Config;
use crate::state::State;
use crate::ui;
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// One bootstrap step: a script file on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// 1-based position in the current run.
    pub index: usize,
    /// File-system-safe name derived from the script file name.
    pub slug: String,
    /// The script path as given by the user (for error messages).
    pub source: String,
}

/// File-system-safe step name: the file stem, lowercased, junk collapsed.
pub fn slug_of(script: &str) -> String {
    let stem = Path::new(script)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "step".to_string());
    let mut slug = String::new();
    for c in stem.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "step".to_string()
    } else {
        slug
    }
}

/// sha256 of the script content, lowercase hex.
pub fn content_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Marker file for a step: $STATE_DIR/provisioned/<vm>/<NN>-<slug>.done.
/// NN is a global per-VM sequence (readable execution order); a re-run of the
/// same slug overwrites its own marker instead of growing the numbering.
fn marker_path(state: &State, vm: &str, seq: usize, slug: &str) -> PathBuf {
    state
        .provisioned_dir(vm)
        .join(format!("{seq:02}-{slug}.done"))
}

/// The marker of this slug, if any: (sequence number, path). The max
/// sequence wins — `max_by_key` keeps this deterministic without hand-rolled
/// comparisons.
fn find_marker(state: &State, vm: &str, slug: &str) -> Option<(usize, PathBuf)> {
    fs::read_dir(state.provisioned_dir(vm))
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let (nn, rest) = name.split_once('-')?;
            (rest.strip_suffix(".done") == Some(slug))
                .then(|| nn.parse::<usize>().ok().map(|n| (n, e.path())))
                .flatten()
        })
        .max_by_key(|(nn, _)| *nn)
}

/// Highest marker sequence number (0 when there are none yet).
fn max_seq(state: &State, vm: &str) -> usize {
    fs::read_dir(state.provisioned_dir(vm))
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .split_once('-')?
                        .0
                        .parse::<usize>()
                        .ok()
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

/// Marker content: the script hash plus the completion timestamp.
fn marker_content(hash: &str) -> String {
    format!(
        "sha256={hash}\ndone={}\n",
        jiff::Zoned::now().strftime("%Y-%m-%d %H:%M:%S")
    )
}

/// Is this step already done with exactly this content? The lookup goes by
/// slug, so it works no matter which position the step had in an earlier run.
pub fn is_done(state: &State, vm: &str, slug: &str, hash: &str) -> bool {
    find_marker(state, vm, slug)
        .and_then(|(_, p)| fs::read_to_string(p).ok())
        .map(|c| c.contains(&format!("sha256={hash}")))
        .unwrap_or(false)
}

/// Build the ordered step list from script paths; every script must exist.
pub fn build_steps(scripts: &[String]) -> Result<Vec<Step>> {
    let mut out = Vec::new();
    for (i, script) in scripts.iter().enumerate() {
        if !Path::new(script).is_file() {
            bail!(
                "provision step {}: the script does not exist: {script}",
                i + 1
            );
        }
        out.push(Step {
            index: i + 1,
            slug: slug_of(script),
            source: script.clone(),
        });
    }
    Ok(out)
}

/// The `--only` filter: match by slug or by 1-based index.
pub fn step_selected(step: &Step, only: Option<&str>) -> bool {
    let Some(only) = only else {
        return true;
    };
    if let Ok(n) = only.parse::<usize>() {
        return n == step.index;
    }
    step.slug == only
}

/// Append a chunk to the provision log (0o600 — output may echo secrets).
///
/// The 0600 permission guarantee is Unix-only; non-Unix hosts fail closed
/// instead of writing secrets into a world-readable log (house pattern of
/// `fsx::windows` / `store_lock::prepare_dir`).
#[cfg(unix)]
fn append_log(state: &State, vm: &str, chunk: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(state.provision_log(vm))?;
    f.write_all(chunk.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn append_log(_state: &State, _vm: &str, _chunk: &str) -> Result<()> {
    bail!(
        "the provision log requires Unix permission bits (0600); \
         Windows hosts are not supported yet"
    )
}

/// Execute one step over ssh and drop a marker on success. Returns false when
/// the step was skipped (already done with the same content, no --force).
pub fn run_step(cfg: &Config, state: &State, vm: &str, step: &Step, force: bool) -> Result<bool> {
    let script = fs::read(&step.source).with_context(|| format!("cannot read {}", step.source))?;
    let hash = content_sha256(&script);
    if !force && is_done(state, vm, &step.slug, &hash) {
        return Ok(false);
    }
    let ip = crate::api::vm_ip(cfg, vm).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{vm}' is not running or has no IP");
    }
    let user = state.conf_value(vm, "SSH_USER", "")?;
    // the preamble carries only facts; secrets are read from guest files by
    // the script itself — never inlined into a process listing
    let mut stdin_script = format!(
        "export VMCRATE_VM_NAME='{vm}'\nexport VMCRATE_VM_IP='{ip}'\nexport VMCRATE_SECRETS_DIR=\"$HOME/{}\"\n",
        crate::platform::guest_secrets_dir().trim_start_matches("~/"),
    )
    .into_bytes();
    stdin_script.extend_from_slice(&script);

    let mut child = Command::new("ssh")
        .args(crate::ssh::ssh_opts(state, vm))
        .args(["-o", "BatchMode=yes"])
        .arg(format!("{user}@{ip}"))
        .arg("/bin/sh -s")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn ssh")?;
    {
        let mut stdin = child.stdin.take().context("ssh has no stdin")?;
        stdin.write_all(&stdin_script)?;
    } // dropped → EOF, /bin/sh -s starts executing
    let out = child.wait_with_output().context("ssh failed")?;

    append_log(
        state,
        vm,
        &format!(
            "=== step {} {} ({} bytes) exit: {} ===\n",
            step.index,
            step.slug,
            script.len(),
            out.status
        ),
    )?;
    append_log(state, vm, &String::from_utf8_lossy(&out.stdout))?;
    append_log(state, vm, &String::from_utf8_lossy(&out.stderr))?;

    if !out.status.success() {
        crate::logging::audit(
            "provision_step_failed",
            vm,
            &format!("{} ({})", step.slug, step.source),
        );
        bail!(
            "provision step {} '{}' failed ({}) — see {}",
            step.index,
            step.slug,
            out.status,
            state.provision_log(vm).display()
        );
    }
    let seq = find_marker(state, vm, &step.slug)
        .map(|(n, _)| n)
        .unwrap_or_else(|| max_seq(state, vm) + 1);
    crate::fsx::write_atomic(
        &marker_path(state, vm, seq, &step.slug),
        &marker_content(&hash),
        0o600,
    )?;
    crate::logging::audit(
        "provision_step_done",
        vm,
        &format!("{} ({})", step.slug, step.source),
    );
    Ok(true)
}

/// Run the steps in order, fail fast. Returns how many steps executed
/// (skipped ones not counted). `only` narrows the run to a single step.
///
/// This is the entry point the compose layer calls with the steps declared in
/// the compose file; the CLI passes --script paths.
pub fn run_steps(
    cfg: &Config,
    state: &State,
    vm: &str,
    scripts: &[String],
    force: bool,
    only: Option<&str>,
) -> Result<usize> {
    let steps = build_steps(scripts)?;
    if steps.is_empty() {
        bail!(
            "no provision steps given — pass --script PATH (or declare them in the compose file)"
        );
    }
    let mut executed = 0;
    for step in &steps {
        if !step_selected(step, only) {
            continue;
        }
        if run_step(cfg, state, vm, step, force)? {
            executed += 1;
        } else {
            ui::info(format!(
                "step {} '{}' already done — skipped",
                step.index, step.slug
            ));
        }
    }
    Ok(executed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn temp_state(tag: &str) -> (crate::testutil::TempDir, State) {
        // never std::env::temp_dir(): macOS canonicalizes it into a system zone
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = crate::testutil::TempDir::new(
            &Path::new(&base).join("Dev"),
            &format!("vmcrate-prov-{tag}"),
        );
        let path = dir.path().to_path_buf();
        (dir, State::new(path))
    }

    #[test]
    fn slug_keeps_underscores_and_alphanumerics() {
        assert_eq!(slug_of("01-install-tools.sh"), "01-install-tools");
        assert_eq!(slug_of("My Weird Script.v2.sh"), "my-weird-script-v2");
        assert_eq!(slug_of("..."), "step");
        // underscores are letters here, not separators
        assert_eq!(slug_of("my_tool"), "my_tool");
    }

    #[test]
    fn marker_lifecycle_skip_rerun_and_changed_content() {
        let (_dir, state) = temp_state("markers");
        let hash = content_sha256(b"echo hi");
        assert!(!is_done(&state, "vm", "install", &hash));
        // first success writes the next free sequence number
        crate::fsx::write_atomic(
            &marker_path(&state, "vm", 1, "install"),
            &marker_content(&hash),
            0o600,
        )
        .unwrap();
        assert!(is_done(&state, "vm", "install", &hash));
        assert_eq!(max_seq(&state, "vm"), 1);
        // different content is not done — the step re-runs
        let hash2 = content_sha256(b"echo bye");
        assert!(!is_done(&state, "vm", "install", &hash2));
        // the re-run overwrites the same marker file, no numbering growth
        let seq = find_marker(&state, "vm", "install").unwrap().0;
        crate::fsx::write_atomic(
            &marker_path(&state, "vm", seq, "install"),
            &marker_content(&hash2),
            0o600,
        )
        .unwrap();
        assert_eq!(max_seq(&state, "vm"), 1);
        assert!(is_done(&state, "vm", "install", &hash2));
        assert!(!is_done(&state, "vm", "install", &hash));
    }

    #[test]
    fn build_steps_requires_existing_scripts_and_numbers_them() {
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir =
            crate::testutil::TempDir::new(&Path::new(&base).join("Dev"), "vmcrate-prov-build");
        let a = dir.join("01-install.sh");
        fs::write(&a, "echo a").unwrap();
        let steps = build_steps(&[a.to_string_lossy().to_string()]).unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].index, 1);
        assert_eq!(steps[0].slug, "01-install");
        assert!(build_steps(&["/no/such/script-xyz".to_string()]).is_err());
        assert!(build_steps(&[]).unwrap().is_empty());
    }

    #[test]
    fn only_filter_matches_slug_or_index() {
        let step = Step {
            index: 2,
            slug: "install".to_string(),
            source: "x.sh".into(),
        };
        assert!(step_selected(&step, None));
        assert!(step_selected(&step, Some("install")));
        assert!(step_selected(&step, Some("2")));
        assert!(!step_selected(&step, Some("1")));
        assert!(!step_selected(&step, Some("other")));
    }
}

#[cfg(test)]
mod seq_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn new_markers_continue_the_global_sequence_and_reuse_slug_numbers() {
        // never std::env::temp_dir(): macOS canonicalizes it into a system zone
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = crate::testutil::TempDir::new(&Path::new(&base).join("Dev"), "vmcrate-prov-seq");
        let state = State::new(dir.path());
        crate::fsx::write_atomic(
            &marker_path(&state, "vm", 1, "deps"),
            &marker_content("hash-1"),
            0o600,
        )
        .unwrap();
        crate::fsx::write_atomic(
            &marker_path(&state, "vm", 2, "tools"),
            &marker_content("hash-2"),
            0o600,
        )
        .unwrap();
        assert_eq!(max_seq(&state, "vm"), 2);
        // a re-run of an old slug finds its own marker number, not the max
        assert_eq!(find_marker(&state, "vm", "deps").unwrap().0, 1);
        assert_eq!(find_marker(&state, "vm", "tools").unwrap().0, 2);
        assert!(find_marker(&state, "vm", "nope").is_none());
    }
}

#[cfg(test)]
mod marker_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn find_marker_prefers_the_highest_sequence_for_a_slug() {
        // never std::env::temp_dir(): macOS canonicalizes it into a system zone
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir =
            crate::testutil::TempDir::new(&Path::new(&base).join("Dev"), "vmcrate-prov-multi");
        let state = State::new(dir.path());
        let hash_a = content_sha256(b"old");
        let hash_b = content_sha256(b"new");
        crate::fsx::write_atomic(
            &marker_path(&state, "vm", 1, "deps"),
            &marker_content(&hash_a),
            0o600,
        )
        .unwrap();
        crate::fsx::write_atomic(
            &marker_path(&state, "vm", 3, "deps"),
            &marker_content(&hash_b),
            0o600,
        )
        .unwrap();
        // the highest sequence wins and its content decides idempotency
        let (seq, path) = find_marker(&state, "vm", "deps").unwrap();
        assert_eq!(seq, 3, "{path:?}");
        assert!(path.to_string_lossy().ends_with("03-deps.done"));
        assert!(is_done(&state, "vm", "deps", &hash_b));
        assert!(!is_done(&state, "vm", "deps", &hash_a));
    }
}
