//! Workspace snapshot, fingerprint, and path-safety tests.
#[path = "../src/workspace.rs"]
mod workspace;

// The production module is private. These aliases let this integration test
// compile its source directly while leaving the secret scanner itself covered
// by the library's security tests.
mod config {
    pub use vmcrate::config::Config;
}
mod security {
    pub fn scan_secrets(
        _cfg: &vmcrate::config::Config,
        _root: &std::path::Path,
    ) -> Vec<std::path::PathBuf> {
        Vec::new()
    }
}

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_ID: AtomicU64 = AtomicU64::new(1);

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "vmcrate-workspace-contract-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
                + TEMP_ID.fetch_add(1, Ordering::Relaxed) as u128
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(path: &Path, args: &[&str]) {
    let _ = git_text(path, args);
}

fn git_text(path: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn snapshot_excludes_repository_metadata_and_respects_private_boundaries() {
    let temp = Temp::new();
    let repo = temp.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo.join("source.txt"), "tracked source\n").unwrap();
    git(&repo, &["add", "source.txt"]);
    git(&repo, &["commit", "-qm", "initial"]);
    let snapshot_path = temp.0.join("state/workspaces/run");
    let snapshot =
        workspace::create_snapshot(&repo, &snapshot_path, std::slice::from_ref(&temp.0)).unwrap();
    assert_eq!(
        fs::read_to_string(snapshot.path.join("source.txt")).unwrap(),
        "tracked source\n"
    );
    assert!(!snapshot.path.join(".git").exists());
    assert!(snapshot.content_sha256.starts_with("sha256:"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&snapshot_path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}

#[test]
fn dirty_and_untracked_sources_are_rejected_without_creating_output() {
    let temp = Temp::new();
    let repo = temp.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo.join("source.txt"), "tracked source\n").unwrap();
    git(&repo, &["add", "source.txt"]);
    git(&repo, &["commit", "-qm", "initial"]);
    fs::write(repo.join("new.txt"), "untracked content\n").unwrap();
    let snapshot = temp.0.join("must-not-exist");
    assert!(workspace::create_snapshot(&repo, &snapshot, std::slice::from_ref(&temp.0)).is_err());
    assert!(!snapshot.exists());
}

#[test]
fn local_git_fsmonitor_hook_is_disabled_during_preflight() {
    let temp = Temp::new();
    let repo = temp.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo.join("source.txt"), "tracked source\n").unwrap();
    git(&repo, &["add", "source.txt"]);
    git(&repo, &["commit", "-qm", "initial"]);
    let marker = temp.0.join("fsmonitor-ran");
    let hook = temp.0.join("fsmonitor.sh");
    fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o700)).unwrap();
    }
    git(&repo, &["config", "core.fsmonitor", hook.to_str().unwrap()]);
    let snapshot = temp.0.join("state/workspaces/run");
    workspace::create_snapshot(&repo, &snapshot, std::slice::from_ref(&temp.0)).unwrap();
    assert!(
        !marker.exists(),
        "workspace preflight must not execute local fsmonitor config"
    );
}

#[test]
fn escaping_committed_symlink_is_rejected() {
    let temp = Temp::new();
    let repo = temp.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../../outside", repo.join("escape")).unwrap();
        git(&repo, &["add", "escape"]);
    }
    #[cfg(windows)]
    {
        // A clean mode-120000 Git tree needs no OS symlink privilege.
        git(&repo, &["config", "--local", "core.symlinks", "false"]);
        git(&repo, &["config", "--local", "core.autocrlf", "false"]);
        let contents = temp.0.join("fixture-blob");
        fs::write(&contents, b"../../outside").unwrap();
        let oid = git_text(
            &repo,
            &[
                "hash-object",
                "-w",
                "--no-filters",
                "--",
                contents.to_str().unwrap(),
            ],
        );
        let entry = format!("120000,{},escape", oid.trim());
        git(&repo, &["update-index", "--add", "--cacheinfo", &entry]);
        git(&repo, &["checkout", "--", "escape"]);
        assert_eq!(fs::read(repo.join("escape")).unwrap(), b"../../outside");
    }
    git(&repo, &["commit", "-qm", "initial"]);
    assert!(git_text(&repo, &["ls-tree", "HEAD", "--", "escape"]).starts_with("120000 blob "));
    assert!(git_text(&repo, &["status", "--porcelain"]).is_empty());
    let snapshot = temp.0.join("snapshot");
    let error = workspace::create_snapshot(&repo, &snapshot, std::slice::from_ref(&temp.0))
        .expect_err("escaping committed symlink must be refused");
    assert!(
        error
            .to_string()
            .contains("symlink escapes the private snapshot"),
        "{error}"
    );
    assert!(!snapshot.exists());
}

/// This is a real OS directory symlink, not a Git mode-120000 entry.
/// Run explicitly on a Windows host with verified symlink privilege.
#[test]
#[cfg(any(unix, windows))]
#[cfg_attr(
    windows,
    ignore = "requires Windows Developer Mode or SeCreateSymbolicLinkPrivilege; run explicitly on an eligible host"
)]
fn symlinked_state_parent_is_rejected() {
    let temp = Temp::new();
    let repo = temp.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo.join("tracked.txt"), b"tracked\n").unwrap();
    git(&repo, &["add", "tracked.txt"]);
    git(&repo, &["commit", "-qm", "initial"]);
    assert!(git_text(&repo, &["status", "--porcelain"]).is_empty());

    let external = temp.0.join("external");
    fs::create_dir(&external).unwrap();
    let state = temp.0.join("state");
    fs::create_dir(&state).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&external, state.join("workspaces")).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(&external, state.join("workspaces"))
        .expect("directory symlink fixture requires Windows Developer Mode or symlink privilege");
    let error = workspace::create_snapshot(
        &repo,
        &state.join("workspaces/run"),
        std::slice::from_ref(&temp.0),
    )
    .expect_err("symlinked snapshot parent must be refused");
    assert!(error.to_string().contains("symbolic link"), "{error}");
    assert!(fs::read_dir(&external).unwrap().next().is_none());
}

#[test]
fn working_snapshot_preserves_staged_unstaged_and_untracked_content() {
    let temp = Temp::new();
    let repo = temp.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo.join("tracked.txt"), "head version\n").unwrap();
    fs::write(repo.join(".gitignore"), "ignored.bin\n").unwrap();
    git(&repo, &["add", "tracked.txt", ".gitignore"]);
    git(&repo, &["commit", "-qm", "initial"]);

    fs::write(repo.join("tracked.txt"), "staged version\n").unwrap();
    git(&repo, &["add", "tracked.txt"]);
    fs::write(repo.join("tracked.txt"), "actual working version\n").unwrap();
    fs::write(repo.join("new.txt"), "untracked version\n").unwrap();
    fs::write(repo.join("ignored.bin"), "must not be copied\n").unwrap();
    let index_before = fs::read(repo.join(".git/index")).unwrap();
    let cfg = vmcrate::config::load().unwrap();
    let fingerprint =
        workspace::fingerprint_working_tree(&cfg, &repo, std::slice::from_ref(&temp.0)).unwrap();
    let snapshot = workspace::create_working_snapshot(
        &cfg,
        &repo,
        &temp.0.join("state/workspaces/run"),
        std::slice::from_ref(&temp.0),
    )
    .unwrap();
    assert_eq!(snapshot.content_sha256, fingerprint.content_sha256);
    assert_eq!(
        fs::read_to_string(snapshot.path.join("tracked.txt")).unwrap(),
        "actual working version\n"
    );
    assert_eq!(
        fs::read_to_string(snapshot.baseline_path.join("new.txt")).unwrap(),
        "untracked version\n"
    );
    assert!(!snapshot.path.join("ignored.bin").exists());
    assert!(!snapshot.path.join(".git").exists());
    assert_eq!(snapshot.tracked_file_count, 2);
    assert_eq!(snapshot.untracked_file_count, 1);
    assert_eq!(snapshot.ignored_file_count, 1);
    assert_eq!(
        fs::read(repo.join(".git/index")).unwrap(),
        index_before,
        "snapshot must not rewrite the user's Git index"
    );
    assert_eq!(
        fs::read_to_string(repo.join("tracked.txt")).unwrap(),
        "actual working version\n"
    );
}

#[test]
fn diff_apply_updates_host_and_advances_baseline_idempotently() {
    let temp = Temp::new();
    let repo = temp.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo.join("edit.txt"), "before\n").unwrap();
    git(&repo, &["add", "edit.txt"]);
    git(&repo, &["commit", "-qm", "initial"]);
    let cfg = vmcrate::config::load().unwrap();
    let mut snapshot = workspace::create_working_snapshot(
        &cfg,
        &repo,
        &temp.0.join("state/workspaces/run"),
        std::slice::from_ref(&temp.0),
    )
    .unwrap();
    fs::write(snapshot.path.join("edit.txt"), "after\n").unwrap();
    fs::write(snapshot.path.join("new.txt"), "new file\n").unwrap();
    let diff = workspace::diff_working_snapshot(&snapshot).unwrap();
    assert_eq!(diff.len(), 2);
    #[cfg(unix)]
    {
        assert_eq!(
            workspace::apply_working_snapshot(&mut snapshot)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            fs::read_to_string(repo.join("edit.txt")).unwrap(),
            "after\n"
        );
        assert_eq!(
            fs::read_to_string(repo.join("new.txt")).unwrap(),
            "new file\n"
        );
        assert!(
            workspace::diff_working_snapshot(&snapshot)
                .unwrap()
                .is_empty()
        );
        assert!(
            workspace::apply_working_snapshot(&mut snapshot)
                .unwrap()
                .is_empty()
        );
    }
    #[cfg(not(unix))]
    {
        // No descriptor-pinned host writes here. Prove refusal kept both
        // the host workspace and the snapshot's baseline unchanged.
        let index_before = fs::read(repo.join(".git/index")).unwrap();
        let baseline = snapshot.baseline_path.join("edit.txt");
        let baseline_before = fs::read(&baseline).unwrap();
        let error = workspace::apply_working_snapshot(&mut snapshot)
            .expect_err("Windows workspace apply must refuse explicitly");
        assert!(
            error
                .to_string()
                .contains("workspace apply requires Unix *at() syscalls"),
            "{error}"
        );
        assert_eq!(fs::read(repo.join("edit.txt")).unwrap(), b"before\n");
        assert!(!repo.join("new.txt").exists());
        assert_eq!(fs::read(repo.join(".git/index")).unwrap(), index_before);
        assert_eq!(fs::read(baseline).unwrap(), baseline_before);
        assert!(!snapshot.baseline_path.join("new.txt").exists());
        assert_eq!(
            fs::read(snapshot.path.join("edit.txt")).unwrap(),
            b"after\n"
        );
        assert_eq!(
            fs::read(snapshot.path.join("new.txt")).unwrap(),
            b"new file\n"
        );
        assert_eq!(workspace::diff_working_snapshot(&snapshot).unwrap(), diff);
    }
}

#[test]
fn diff_apply_conflicts_before_writing_any_host_path() {
    let temp = Temp::new();
    let repo = temp.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    fs::write(repo.join("a.txt"), "a0\n").unwrap();
    fs::write(repo.join("b.txt"), "b0\n").unwrap();
    git(&repo, &["add", "a.txt", "b.txt"]);
    git(&repo, &["commit", "-qm", "initial"]);
    let cfg = vmcrate::config::load().unwrap();
    let mut snapshot = workspace::create_working_snapshot(
        &cfg,
        &repo,
        &temp.0.join("state/workspaces/run"),
        std::slice::from_ref(&temp.0),
    )
    .unwrap();
    fs::write(snapshot.path.join("a.txt"), "agent a\n").unwrap();
    fs::write(snapshot.path.join("b.txt"), "agent b\n").unwrap();
    fs::write(repo.join("b.txt"), "human edit\n").unwrap();
    assert!(workspace::apply_working_snapshot(&mut snapshot).is_err());
    assert_eq!(fs::read_to_string(repo.join("a.txt")).unwrap(), "a0\n");
    assert_eq!(
        fs::read_to_string(repo.join("b.txt")).unwrap(),
        "human edit\n"
    );
}
