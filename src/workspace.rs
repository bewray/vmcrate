//! Private, host-side snapshots of clean Git workspaces for agent sandboxes.
//!
//! Snapshots contain tracked blobs only. They deliberately have no `.git`
//! directory, remotes, credential helpers, hooks, alternates, or host mount.

#![allow(dead_code)] // staged workspace transfer; wired into the run/attach flow in 0.3.

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};

#[allow(dead_code)] // consumed by the guest-transfer/orchestration stage
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub repository: PathBuf,
    pub commit: String,
    pub tree: String,
    pub path: PathBuf,
    pub content_sha256: String,
}

/// A consistent capture of the user's actual working tree. `baseline_path`
/// preserves the pre-run bytes and modes; `path` is a separate writable copy.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkingSnapshot {
    pub repository: PathBuf,
    pub commit: String,
    pub tree: String,
    pub index_sha256: String,
    pub baseline_path: PathBuf,
    pub path: PathBuf,
    pub content_sha256: String,
    pub tracked_file_count: usize,
    pub untracked_file_count: usize,
    pub ignored_file_count: usize,
    pub absent_tracked_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceChange {
    pub path: PathBuf,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub before_mode: Option<u32>,
    pub after_mode: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkingTreeFingerprint {
    pub commit: String,
    pub tree: String,
    pub index_sha256: String,
    pub content_sha256: String,
    pub tracked_file_count: usize,
    pub untracked_file_count: usize,
    pub ignored_file_count: usize,
    pub absent_tracked_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct FileValue {
    mode: u32,
    bytes: Vec<u8>,
}

/// Compare the immutable pre-run baseline to the writable task tree. Guest
/// output is treated as untrusted: links and special files are rejected.
pub fn diff_working_snapshot(snapshot: &WorkingSnapshot) -> Result<Vec<WorkspaceChange>> {
    let before = scan_private_tree(&snapshot.baseline_path, true)?;
    let after = scan_private_tree(&snapshot.path, true)?;
    let paths: std::collections::BTreeSet<_> = before.keys().chain(after.keys()).cloned().collect();
    let mut changes = Vec::new();
    for path in paths {
        let left = before.get(&path);
        let right = after.get(&path);
        if left.map(|f| (&f.mode, &f.bytes)) != right.map(|f| (&f.mode, &f.bytes)) {
            changes.push(WorkspaceChange {
                path,
                before_sha256: left.map(|f| format!("sha256:{:x}", Sha256::digest(&f.bytes))),
                after_sha256: right.map(|f| format!("sha256:{:x}", Sha256::digest(&f.bytes))),
                before_mode: left.map(|f| f.mode),
                after_mode: right.map(|f| f.mode),
            });
        }
    }
    Ok(changes)
}

/// Apply a reviewed task tree to the original workspace. Every changed path
/// must still match the captured baseline; all outputs are staged before the
/// first host write. A partial failure is rolled back only while targets still
/// equal this transaction's output, preserving concurrent human edits.
pub fn apply_working_snapshot(snapshot: &mut WorkingSnapshot) -> Result<Vec<WorkspaceChange>> {
    apply_working_snapshot_inner(snapshot, || {})
}

#[cfg(test)]
fn apply_working_snapshot_with_hook<F>(
    snapshot: &mut WorkingSnapshot,
    after_preflight: F,
) -> Result<Vec<WorkspaceChange>>
where
    F: FnOnce(),
{
    apply_working_snapshot_inner(snapshot, after_preflight)
}

/// Applying a snapshot back to the host workspace is Unix-only by nature: it
/// pins directory descriptors and replays changes through `*at()` syscalls so
/// no path component can be swapped mid-transaction. Non-Unix hosts fail
/// closed (house pattern of `fsx::windows`).
#[cfg(unix)]
fn apply_working_snapshot_inner<F>(
    snapshot: &mut WorkingSnapshot,
    after_preflight: F,
) -> Result<Vec<WorkspaceChange>>
where
    F: FnOnce(),
{
    let changes = diff_working_snapshot(snapshot)?;
    if changes.is_empty() {
        return Ok(changes);
    }
    let baseline = scan_private_tree(&snapshot.baseline_path, true)?;
    // Unchanged tracked symlinks are materialised into the task tree by
    // `write_working_snapshot`; the guard below still refuses every symlink
    // *change* before the first host write, so the task scan must accept them.
    let task = scan_private_tree(&snapshot.path, true)?;
    let root = open_workspace_root(&snapshot.repository)?;
    let mut outputs = std::collections::BTreeMap::new();
    let mut originals = std::collections::BTreeMap::new();
    for change in &changes {
        let expected = baseline.get(&change.path);
        let current = read_workspace_node_at(&root, &change.path)?;
        if !same_node(expected, current.as_ref().map(|node| &node.value)) {
            bail!(
                "workspace apply conflict at {}; no changes were written",
                change.path.display()
            );
        }
        if expected.is_some_and(|node| node.mode == 0o120000)
            || task
                .get(&change.path)
                .is_some_and(|node| node.mode == 0o120000)
        {
            bail!(
                "workspace apply refuses symlink changes: {}",
                change.path.display()
            );
        }
        originals.insert(
            change.path.clone(),
            current.map(|node| node.into_original()),
        );
        outputs.insert(change.path.clone(), task.get(&change.path).cloned());
    }

    let stage = snapshot
        .path
        .parent()
        .ok_or_else(|| anyhow!("workspace snapshot has no private parent"))?
        .join(format!(".apply-{}", random_token()?));
    create_private_dir(&stage)?;
    after_preflight();
    let result = apply_staged_at(&root, &changes, &outputs, &originals, &stage);
    match result {
        Ok(()) => {
            let _ = fs::remove_dir_all(&stage);
        }
        Err(error) => {
            return Err(error.context(format!(
                "workspace transaction recovery files are under {}",
                stage.display()
            )));
        }
    }

    // A successful apply becomes the new baseline. Construct it privately and
    // swap directory names only after all host writes have completed.
    let next = snapshot
        .path
        .parent()
        .unwrap()
        .join(format!(".baseline-{}", random_token()?));
    create_private_dir(&next)?;
    let mut next_values = baseline;
    for (relative, value) in &outputs {
        match value {
            Some(value) => {
                next_values.insert(relative.clone(), value.clone());
            }
            None => {
                next_values.remove(relative);
            }
        }
    }
    for (relative, value) in &next_values {
        write_snapshot_node(&next, relative, value.mode, &value.bytes)?;
    }
    let old = snapshot
        .path
        .parent()
        .unwrap()
        .join(format!(".baseline-old-{}", random_token()?));
    fs::rename(&snapshot.baseline_path, &old)?;
    if let Err(error) = fs::rename(&next, &snapshot.baseline_path) {
        let _ = fs::rename(&old, &snapshot.baseline_path);
        return Err(error.into());
    }
    let _ = fs::remove_dir_all(old);
    Ok(changes)
}

#[cfg(not(unix))]
fn apply_working_snapshot_inner<F>(
    _snapshot: &mut WorkingSnapshot,
    _after_preflight: F,
) -> Result<Vec<WorkspaceChange>>
where
    F: FnOnce(),
{
    bail!(
        "workspace apply requires Unix *at() syscalls for descriptor-pinned writes; \
         Windows hosts are not supported yet"
    )
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NodeStamp {
    device: u64,
    inode: u64,
}

#[cfg(unix)]
#[derive(Debug, Clone)]
struct WorkspaceNode {
    value: (u32, String, Option<Vec<u8>>),
    stamp: NodeStamp,
}

#[cfg(unix)]
#[derive(Debug, Clone)]
struct OriginalNode {
    value: Option<FileValue>,
    stamp: Option<NodeStamp>,
}

#[cfg(unix)]
impl WorkspaceNode {
    fn into_original(self) -> OriginalNode {
        OriginalNode {
            value: Some(FileValue {
                mode: self.value.0,
                bytes: self.value.2.unwrap_or_default(),
            }),
            stamp: Some(self.stamp),
        }
    }
}

#[cfg(unix)]
fn open_workspace_root(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("cannot pin workspace root {}", path.display()))
}

#[cfg(unix)]
fn path_components(path: &Path) -> Result<(Vec<std::ffi::CString>, std::ffi::CString)> {
    use std::os::unix::ffi::OsStrExt;
    let components = path.components().collect::<Vec<_>>();
    if components.is_empty() {
        bail!("workspace path is empty");
    }
    let mut names = Vec::with_capacity(components.len());
    for component in &components {
        let Component::Normal(name) = component else {
            bail!("unsafe workspace path: {}", path.display());
        };
        names.push(std::ffi::CString::new(name.as_bytes())?);
    }
    let leaf = names
        .pop()
        .ok_or_else(|| anyhow!("workspace path is empty"))?;
    Ok((names, leaf))
}

#[cfg(unix)]
fn open_parent_at(
    root: &std::fs::File,
    path: &Path,
    create: bool,
) -> Result<Option<(std::fs::File, std::ffi::CString)>> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let (parents, leaf) = path_components(path)?;
    let duplicate = unsafe { libc::fcntl(root.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error()).context("cannot duplicate workspace root fd");
    }
    // SAFETY: fcntl returned a new owned descriptor.
    let mut current = unsafe { std::fs::File::from_raw_fd(duplicate) };
    for name in parents {
        let mut fd = unsafe {
            libc::openat(
                current.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound && create {
                let mkdir = unsafe { libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o755) };
                if mkdir != 0 {
                    let mkdir_error = std::io::Error::last_os_error();
                    if mkdir_error.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(mkdir_error)
                            .context("cannot create workspace directory safely");
                    }
                }
                fd = unsafe {
                    libc::openat(
                        current.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("workspace parent changed during safe directory creation");
                }
            } else if error.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            } else {
                return Err(error).with_context(|| {
                    format!(
                        "workspace parent is not a real directory: {}",
                        path.display()
                    )
                });
            }
        }
        // SAFETY: openat returned a new owned directory descriptor.
        current = unsafe { std::fs::File::from_raw_fd(fd) };
    }
    Ok(Some((current, leaf)))
}

#[cfg(unix)]
fn read_workspace_node_at(root: &std::fs::File, path: &Path) -> Result<Option<WorkspaceNode>> {
    use std::os::fd::AsRawFd;
    let Some((parent, leaf)) = open_parent_at(root, path, false)? else {
        return Ok(None);
    };
    let mut before: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            &mut before,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error).context("cannot inspect workspace entry safely");
    }
    let stamp = NodeStamp {
        device: before.st_dev as u64,
        inode: before.st_ino as u64,
    };
    let file_type = before.st_mode & libc::S_IFMT;
    let (mode, bytes) = if file_type == libc::S_IFLNK {
        let mut buffer = vec![0u8; 4096];
        let count = unsafe {
            libc::readlinkat(
                parent.as_raw_fd(),
                leaf.as_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if count < 0 {
            return Err(std::io::Error::last_os_error()).context("cannot read workspace symlink");
        }
        buffer.truncate(count as usize);
        validate_symlink_target(path, &buffer)?;
        let mut after: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                leaf.as_ptr(),
                &mut after,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || after.st_dev != before.st_dev
            || after.st_ino != before.st_ino
        {
            bail!(
                "workspace symlink changed while being inspected: {}",
                path.display()
            );
        }
        (0o120000, buffer)
    } else if file_type == libc::S_IFREG {
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("cannot open workspace file safely");
        }
        // SAFETY: openat returned a new owned descriptor.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_WORKSPACE_BYTES {
            bail!("workspace file is special or too large: {}", path.display());
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes)?;
        let after = file.metadata()?;
        #[cfg(unix)]
        let mode_changed = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o777 != after.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode_changed = false;
        if metadata.len() != after.len()
            || metadata.modified().ok() != after.modified().ok()
            || mode_changed
            || bytes.len() as u64 != after.len()
        {
            bail!(
                "workspace changed while reading {}; retry apply",
                path.display()
            );
        }
        let mut named: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                leaf.as_ptr(),
                &mut named,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || named.st_dev as u64 != stamp.device
            || named.st_ino as u64 != stamp.inode
        {
            bail!(
                "workspace entry changed while being inspected: {}",
                path.display()
            );
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            if after.permissions().mode() & 0o111 != 0 {
                0o100755
            } else {
                0o100644
            }
        };
        #[cfg(not(unix))]
        let mode = 0o100644;
        (mode, bytes)
    } else {
        bail!(
            "workspace contains a special file or submodule: {}",
            path.display()
        );
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    Ok(Some(WorkspaceNode {
        value: (mode, digest, Some(bytes)),
        stamp,
    }))
}

#[cfg(unix)]
fn apply_staged_at(
    root: &std::fs::File,
    changes: &[WorkspaceChange],
    outputs: &std::collections::BTreeMap<PathBuf, Option<FileValue>>,
    originals: &std::collections::BTreeMap<PathBuf, Option<OriginalNode>>,
    stage: &Path,
) -> Result<()> {
    for (path, value) in outputs {
        if let Some(value) = value {
            write_snapshot_node(stage, path, value.mode, &value.bytes)?;
        }
    }
    let mut written = Vec::<AppliedNode>::new();
    for change in changes {
        let original = originals.get(&change.path).and_then(Option::as_ref);
        let current = read_workspace_node_at(root, &change.path)?;
        if !same_original(original, current.as_ref()) {
            rollback_at(root, &written, outputs, originals, stage)?;
            bail!(
                "workspace apply conflict at {}; earlier writes were rolled back",
                change.path.display()
            );
        }
        let outcome = mutate_workspace_node(
            root,
            &change.path,
            outputs.get(&change.path).and_then(Option::as_ref),
            original,
        );
        let outcome = outcome.map(|applied| written.push(applied));
        if let Err(error) = outcome {
            rollback_at(root, &written, outputs, originals, stage)?;
            return Err(error)
                .context("workspace apply write failed; earlier changes were rolled back");
        }
    }
    for item in &written {
        if let Some(name) = &item.recovery_name
            && let Some((parent, _)) = open_parent_at(root, &item.path, false)?
        {
            let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) };
        }
    }
    Ok(())
}

#[cfg(unix)]
fn same_original(expected: Option<&OriginalNode>, actual: Option<&WorkspaceNode>) -> bool {
    match (expected, actual) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            left.stamp == Some(right.stamp) && same_node(left.value.as_ref(), Some(&right.value))
        }
        _ => false,
    }
}

#[cfg(unix)]
#[derive(Debug)]
struct AppliedNode {
    path: PathBuf,
    output_stamp: Option<NodeStamp>,
    recovery_name: Option<std::ffi::CString>,
}

#[cfg(unix)]
fn mutate_workspace_node(
    root: &std::fs::File,
    path: &Path,
    output: Option<&FileValue>,
    expected: Option<&OriginalNode>,
) -> Result<AppliedNode> {
    use std::os::fd::AsRawFd;
    let (parent, leaf) = open_parent_at(root, path, true)?
        .ok_or_else(|| anyhow!("workspace parent is missing: {}", path.display()))?;
    let current = read_workspace_node_at(root, path)?;
    if !same_original(expected, current.as_ref()) {
        bail!(
            "workspace entry changed immediately before apply: {}",
            path.display()
        );
    }
    match output {
        Some(value) => {
            let temp = std::ffi::CString::new(format!(".vmcrate-apply-{}", random_token()?))?;
            let mode = if value.mode & 0o111 != 0 {
                0o700
            } else {
                0o600
            };
            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    temp.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    mode,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("cannot create staged apply file");
            }
            // SAFETY: openat returned a new owned descriptor.
            let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
            file.write_all(&value.bytes)?;
            file.sync_all()?;
            set_host_mode_file(&file, value.mode)?;
            use std::os::unix::fs::MetadataExt;
            let staged_meta = file.metadata()?;
            let staged_stamp = NodeStamp {
                device: staged_meta.dev(),
                inode: staged_meta.ino(),
            };
            drop(file);
            let current = read_workspace_node_at(root, path)?;
            if !same_original(expected, current.as_ref()) {
                let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), temp.as_ptr(), 0) };
                bail!(
                    "workspace entry changed immediately before apply: {}",
                    path.display()
                );
            }
            let recovery_name = if expected.is_some() {
                if let Err(error) = exchange_at(parent.as_raw_fd(), &temp, &leaf) {
                    let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), temp.as_ptr(), 0) };
                    return Err(error)
                        .context("filesystem does not support safe workspace replacement");
                }
                let displaced = read_named_node_at(&parent, &temp, path)?;
                if !same_original(expected, displaced.as_ref()) {
                    let installed = read_workspace_node_at(root, path)?;
                    if installed
                        .as_ref()
                        .is_some_and(|node| node.stamp == staged_stamp)
                        && exchange_at(parent.as_raw_fd(), &temp, &leaf).is_ok()
                    {
                        let displaced_again = read_named_node_at(&parent, &temp, path)?;
                        if displaced_again
                            .as_ref()
                            .is_some_and(|node| node.stamp == staged_stamp)
                        {
                            let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), temp.as_ptr(), 0) };
                            bail!(
                                "workspace entry was replaced during atomic apply; user file was restored at {}",
                                path.display()
                            );
                        }
                        bail!(
                            "workspace entry changed during recovery; preserved concurrent file as {}",
                            temp.to_string_lossy()
                        );
                    }
                    bail!(
                        "workspace entry was replaced during atomic apply; preserved displaced file as {}",
                        temp.to_string_lossy()
                    );
                }
                Some(temp)
            } else {
                if unsafe {
                    libc::linkat(
                        parent.as_raw_fd(),
                        temp.as_ptr(),
                        parent.as_raw_fd(),
                        leaf.as_ptr(),
                        0,
                    )
                } != 0
                {
                    let error = std::io::Error::last_os_error();
                    let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), temp.as_ptr(), 0) };
                    return Err(error).context("workspace create target appeared during apply");
                }
                let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), temp.as_ptr(), 0) };
                None
            };
            let installed = read_workspace_node_at(root, path)?;
            let installed_stamp = installed.as_ref().map(|node| node.stamp);
            if !installed
                .as_ref()
                .is_some_and(|node| same_node(Some(value), Some(&node.value)))
            {
                bail!("workspace output changed during apply; recovery file retained");
            }
            Ok(AppliedNode {
                path: path.to_path_buf(),
                output_stamp: installed_stamp,
                recovery_name,
            })
        }
        None => {
            if expected.is_none() {
                return Ok(AppliedNode {
                    path: path.to_path_buf(),
                    output_stamp: None,
                    recovery_name: None,
                });
            }
            let current = read_workspace_node_at(root, path)?;
            if !same_original(expected, current.as_ref()) {
                bail!(
                    "workspace entry changed immediately before delete: {}",
                    path.display()
                );
            }
            let recovery = std::ffi::CString::new(format!(".vmcrate-delete-{}", random_token()?))?;
            if unsafe {
                libc::renameat(
                    parent.as_raw_fd(),
                    leaf.as_ptr(),
                    parent.as_raw_fd(),
                    recovery.as_ptr(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("cannot stage workspace deletion safely");
            }
            let displaced = read_named_node_at(&parent, &recovery, path)?;
            if !same_original(expected, displaced.as_ref()) {
                if unsafe {
                    libc::linkat(
                        parent.as_raw_fd(),
                        recovery.as_ptr(),
                        parent.as_raw_fd(),
                        leaf.as_ptr(),
                        0,
                    )
                } == 0
                {
                    let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), recovery.as_ptr(), 0) };
                    bail!(
                        "workspace entry changed during delete; current file was restored at {}",
                        path.display()
                    );
                }
                bail!(
                    "workspace entry changed during delete; preserved displaced file as {}",
                    recovery.to_string_lossy()
                );
            }
            Ok(AppliedNode {
                path: path.to_path_buf(),
                output_stamp: None,
                recovery_name: Some(recovery),
            })
        }
    }
}

#[cfg(unix)]
#[allow(clippy::collapsible_match)] // the guard runs a fallible rollback; the explicit arm body is clearer
fn rollback_at(
    root: &std::fs::File,
    written: &[AppliedNode],
    outputs: &std::collections::BTreeMap<PathBuf, Option<FileValue>>,
    originals: &std::collections::BTreeMap<PathBuf, Option<OriginalNode>>,
    stage: &Path,
) -> Result<()> {
    let mut conflicts = Vec::new();
    for item in written.iter().rev() {
        let path = &item.path;
        let now = match read_workspace_node_at(root, path) {
            Ok(now) => now,
            Err(_) => {
                conflicts.push(path.display().to_string());
                continue;
            }
        };
        let expected = outputs.get(path).and_then(Option::as_ref);
        let matches_output = match (expected, now.as_ref()) {
            (None, None) => item.output_stamp.is_none(),
            (Some(value), Some(node)) => {
                Some(node.stamp) == item.output_stamp && same_node(Some(value), Some(&node.value))
            }
            _ => false,
        };
        if !matches_output {
            conflicts.push(path.display().to_string());
            continue;
        }
        let original = originals.get(path).and_then(Option::as_ref);
        match original.and_then(|node| node.value.as_ref()) {
            Some(_backup) if expected.is_none() => {
                if restore_deleted_at(root, item, original).is_err() {
                    conflicts.push(path.display().to_string());
                }
            }
            Some(backup) => {
                if restore_recovery(root, item, backup).is_err() {
                    conflicts.push(path.display().to_string());
                }
            }
            None if now.is_some() => {
                if remove_created_at(root, item, expected).is_err() {
                    conflicts.push(path.display().to_string());
                }
            }
            None if item.recovery_name.is_some() => {
                if restore_deleted_at(root, item, original).is_err() {
                    conflicts.push(path.display().to_string());
                }
            }
            None => {}
        }
    }
    if conflicts.is_empty() {
        Ok(())
    } else {
        bail!(
            "rollback conflict; concurrent edits preserved at {}. Recovery copies remain under {}",
            conflicts.join(", "),
            stage.display()
        )
    }
}

#[cfg(unix)]
fn read_named_node_at(
    parent: &std::fs::File,
    name: &std::ffi::CString,
    display_path: &Path,
) -> Result<Option<WorkspaceNode>> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let duplicate = unsafe { libc::fcntl(parent.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: fcntl returned a new owned descriptor.
    let parent = unsafe { std::fs::File::from_raw_fd(duplicate) };
    let path = PathBuf::from(name.to_string_lossy().as_ref());
    read_workspace_node_at(&parent, &path)
        .map_err(|error| error.context(display_path.display().to_string()))
}

#[cfg(unix)]
fn exchange_at(
    dirfd: libc::c_int,
    left: &std::ffi::CString,
    right: &std::ffi::CString,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn renameatx_np(
                fromfd: libc::c_int,
                from: *const libc::c_char,
                tofd: libc::c_int,
                to: *const libc::c_char,
                flags: libc::c_uint,
            ) -> libc::c_int;
        }
        const RENAME_SWAP: libc::c_uint = 0x00000002;
        let rc = unsafe { renameatx_np(dirfd, left.as_ptr(), dirfd, right.as_ptr(), RENAME_SWAP) };
        if rc == 0 {
            return Ok(());
        }
        Err(std::io::Error::last_os_error()).context("atomic exchange is unavailable")
    }
    #[cfg(target_os = "linux")]
    {
        const RENAME_EXCHANGE: libc::c_uint = 2;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                dirfd,
                left.as_ptr(),
                dirfd,
                right.as_ptr(),
                RENAME_EXCHANGE,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        Err(std::io::Error::last_os_error()).context("atomic exchange is unavailable")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (dirfd, left, right);
        bail!("safe atomic workspace replacement is unsupported on this platform");
    }
}

#[cfg(unix)]
fn restore_recovery(root: &std::fs::File, item: &AppliedNode, _backup: &FileValue) -> Result<()> {
    use std::os::fd::AsRawFd;
    let (parent, leaf) = open_parent_at(root, &item.path, false)?
        .ok_or_else(|| anyhow!("workspace parent changed during rollback"))?;
    let recovery = item
        .recovery_name
        .as_ref()
        .ok_or_else(|| anyhow!("workspace recovery inode is missing"))?;
    let current = read_workspace_node_at(root, &item.path)?;
    if !current
        .as_ref()
        .is_some_and(|node| Some(node.stamp) == item.output_stamp)
    {
        bail!("workspace output changed before rollback");
    }
    exchange_at(parent.as_raw_fd(), recovery, &leaf)?;
    let displaced = read_named_node_at(&parent, recovery, &item.path)?;
    if !displaced
        .as_ref()
        .is_some_and(|node| Some(node.stamp) == item.output_stamp)
    {
        bail!(
            "concurrent workspace file preserved during rollback as {}",
            recovery.to_string_lossy()
        );
    }
    let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), recovery.as_ptr(), 0) };
    Ok(())
}

#[cfg(unix)]
fn restore_deleted_at(
    root: &std::fs::File,
    item: &AppliedNode,
    expected: Option<&OriginalNode>,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    let (parent, leaf) = open_parent_at(root, &item.path, false)?
        .ok_or_else(|| anyhow!("workspace parent changed during rollback"))?;
    let recovery = item
        .recovery_name
        .as_ref()
        .ok_or_else(|| anyhow!("workspace recovery inode is missing"))?;
    let original = read_named_node_at(&parent, recovery, &item.path)?;
    if !same_original(expected, original.as_ref()) {
        bail!("deleted workspace entry changed before rollback");
    }
    if unsafe {
        libc::linkat(
            parent.as_raw_fd(),
            recovery.as_ptr(),
            parent.as_raw_fd(),
            leaf.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error())
            .context("cannot restore deleted workspace file without overwrite");
    }
    let _ = unsafe { libc::unlinkat(parent.as_raw_fd(), recovery.as_ptr(), 0) };
    Ok(())
}

#[cfg(unix)]
fn remove_created_at(
    root: &std::fs::File,
    item: &AppliedNode,
    expected: Option<&FileValue>,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    let (parent, leaf) = open_parent_at(root, &item.path, false)?
        .ok_or_else(|| anyhow!("workspace parent changed during rollback"))?;
    let current = read_workspace_node_at(root, &item.path)?;
    if !current.as_ref().is_some_and(|node| {
        Some(node.stamp) == item.output_stamp && same_node(expected, Some(&node.value))
    }) {
        bail!("created workspace output changed before rollback");
    }
    if unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(unix)]
fn set_host_mode_file(file: &std::fs::File, mode: u32) -> Result<()> {
    use std::os::fd::AsRawFd;
    if unsafe {
        libc::fchmod(
            file.as_raw_fd(),
            if mode & 0o111 != 0 { 0o755 } else { 0o644 },
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("cannot set workspace file mode");
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_host_mode_file(_file: &std::fs::File, _mode: u32) -> Result<()> {
    Ok(())
}

fn atomic_replace(target: &Path, value: &FileValue) -> Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow!("workspace target has no parent"))?;
    let temp = parent.join(format!(".vmcrate-apply-{}", random_token()?));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if value.mode & 0o111 != 0 {
                0o700
            } else {
                0o600
            });
        }
        let mut output = options.open(&temp)?;
        output.write_all(&value.bytes)?;
        output.sync_all()?;
        set_host_mode(&temp, value.mode)?;
        fs::rename(&temp, target)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(unix)]
fn same_node(
    expected: Option<&FileValue>,
    actual: Option<&(u32, String, Option<Vec<u8>>)>,
) -> bool {
    match (expected, actual) {
        (None, None) => true,
        (Some(left), Some((mode, _, Some(bytes)))) => left.mode == *mode && left.bytes == *bytes,
        _ => false,
    }
}

fn scan_private_tree(
    root: &Path,
    allow_links: bool,
) -> Result<std::collections::BTreeMap<PathBuf, FileValue>> {
    fn visit(
        root: &Path,
        current: &Path,
        allow_links: bool,
        out: &mut std::collections::BTreeMap<PathBuf, FileValue>,
    ) -> Result<()> {
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                visit(root, &path, allow_links, out)?;
            } else if metadata.is_file() && !metadata.file_type().is_symlink() {
                let relative = path.strip_prefix(root)?.to_path_buf();
                validate_relative(&relative)?;
                let bytes = fs::read(&path)?;
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o111 != 0 {
                        0o100755
                    } else {
                        0o100644
                    }
                };
                #[cfg(not(unix))]
                let mode = 0o100644;
                out.insert(relative, FileValue { mode, bytes });
            } else if metadata.file_type().is_symlink() && allow_links {
                let relative = path.strip_prefix(root)?.to_path_buf();
                let bytes = fs::read_link(&path)?
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec();
                validate_symlink_target(&relative, &bytes)?;
                out.insert(
                    relative,
                    FileValue {
                        mode: 0o120000,
                        bytes,
                    },
                );
            } else {
                bail!(
                    "workspace task contains a link or special file: {}",
                    path.display()
                );
            }
        }
        Ok(())
    }
    let mut out = std::collections::BTreeMap::new();
    visit(root, root, allow_links, &mut out)?;
    Ok(out)
}

fn create_host_dirs(path: &Path, root: &Path) -> Result<()> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| anyhow!("workspace path escaped repository"))?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            bail!("unsafe workspace parent path")
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => bail!(
                "workspace parent is not a real directory: {}",
                current.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&current)?,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_host_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if mode & 0o111 != 0 { 0o755 } else { 0o644 }),
    )?;
    Ok(())
}
#[cfg(not(unix))]
fn set_host_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

fn random_token() -> Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 8];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Resolve and admit a repository root inside one of the configured workspace
/// roots. The current working tree is captured separately from Git's HEAD.
pub fn validate_repository(
    path: &Path,
    allowed_roots: &[PathBuf],
) -> Result<(PathBuf, String, String)> {
    let requested = fs::canonicalize(path)
        .with_context(|| format!("cannot resolve workspace {}", path.display()))?;
    if !requested.is_dir() {
        bail!("workspace is not a directory: {}", requested.display());
    }
    let root = git(&requested, &["rev-parse", "--show-toplevel"])?;
    let root = PathBuf::from(String::from_utf8(root.stdout)?.trim());
    let root = fs::canonicalize(root)?;
    if requested != root {
        bail!(
            "workspace must name the Git repository root: {}",
            root.display()
        );
    }
    if !is_under_allowed_root(&root, allowed_roots)? {
        bail!("workspace is outside the configured ALLOWED_MOUNT_ROOTS");
    }
    let commit =
        String::from_utf8(git(&root, &["rev-parse", "--verify", "HEAD^{commit}"])?.stdout)?
            .trim()
            .to_owned();
    let tree = String::from_utf8(git(&root, &["rev-parse", "--verify", "HEAD^{tree}"])?.stdout)?
        .trim()
        .to_owned();
    Ok((root, commit, tree))
}

/// Copy committed Git blobs into a new private directory without copying the
/// repository's `.git` data or invoking checkout filters/hooks. The caller
/// owns cleanup if a later phase fails; this function only removes a directory
/// it created when snapshot construction itself fails.
#[allow(dead_code)] // validated independently before enabling VM mutation
pub fn create_snapshot(
    path: &Path,
    destination: &Path,
    allowed_roots: &[PathBuf],
) -> Result<Snapshot> {
    let (repository, commit, tree) = validate_repository(path, allowed_roots)?;
    ensure_clean_repository(&repository)?;
    let name = destination
        .file_name()
        .ok_or_else(|| anyhow!("workspace snapshot destination needs a final directory name"))?;
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow!("workspace snapshot destination needs a parent directory"))?;
    create_private_parents(parent)?;
    let destination = fs::canonicalize(parent)?.join(name);
    if fs::symlink_metadata(&destination).is_ok() {
        bail!(
            "workspace snapshot destination already exists: {}",
            destination.display()
        );
    }
    create_private_dir(&destination)?;
    let result = snapshot_tree(&repository, &tree, &destination, &commit);
    match result {
        Ok(snapshot) => Ok(snapshot),
        Err(error) => {
            let _ = fs::remove_dir_all(destination);
            Err(error)
        }
    }
}

/// Capture staged, unstaged and nonignored untracked content from the actual
/// source tree. Ignored untracked files are omitted but counted. A pair of
/// matching filesystem/index captures is required before bytes are staged.
#[allow(dead_code)]
pub fn create_working_snapshot(
    cfg: &crate::config::Config,
    path: &Path,
    destination: &Path,
    allowed_roots: &[PathBuf],
) -> Result<WorkingSnapshot> {
    let (repository, _, _) = validate_repository(path, allowed_roots)?;
    let basename = destination
        .file_name()
        .ok_or_else(|| anyhow!("workspace snapshot destination needs a final directory name"))?;
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow!("workspace snapshot destination needs a parent directory"))?;
    create_private_parents(parent)?;
    let root = fs::canonicalize(parent)?.join(basename);
    if fs::symlink_metadata(&root).is_ok() {
        bail!(
            "workspace snapshot destination already exists: {}",
            root.display()
        );
    }
    create_private_dir(&root)?;
    let result = (|| {
        for attempt in 0..2 {
            let first = capture_worktree(cfg, &repository, true)?;
            let second = capture_worktree(cfg, &repository, false)?;
            if first.fingerprint == second.fingerprint {
                return write_working_snapshot(&repository, &root, first);
            }
            if attempt == 1 {
                bail!("workspace is changing during snapshot; stop edits and retry");
            }
        }
        unreachable!("bounded capture loop returns or errors")
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(root);
    }
    result
}

/// Hash the current workspace with the same stability and path checks used by
/// snapshot creation, without writing any files. Run identity uses this value
/// before deciding whether an existing run may be reused.
pub fn fingerprint_working_tree(
    cfg: &crate::config::Config,
    path: &Path,
    allowed_roots: &[PathBuf],
) -> Result<WorkingTreeFingerprint> {
    let (repository, _, _) = validate_repository(path, allowed_roots)?;
    for attempt in 0..2 {
        let first = capture_worktree(cfg, &repository, false)?;
        let second = capture_worktree(cfg, &repository, false)?;
        if first.fingerprint == second.fingerprint {
            return Ok(fingerprint_from_capture(first));
        }
        if attempt == 1 {
            bail!("workspace is changing during fingerprint; stop edits and retry");
        }
    }
    unreachable!("bounded fingerprint loop returns or errors")
}

fn fingerprint_from_capture(capture: WorktreeCapture) -> WorkingTreeFingerprint {
    let mut hasher = Sha256::new();
    for (path, mode, digest) in &capture.fingerprint.nodes {
        let bytes = path.as_os_str().as_encoded_bytes();
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
        hasher.update(mode.to_be_bytes());
        hasher.update(digest.as_bytes());
    }
    for path in &capture.fingerprint.absent {
        let bytes = path.as_os_str().as_encoded_bytes();
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
        hasher.update(0u32.to_be_bytes());
        hasher.update(b"absent");
    }
    WorkingTreeFingerprint {
        commit: capture.fingerprint.commit,
        tree: capture.fingerprint.tree,
        index_sha256: capture.fingerprint.index_sha256,
        content_sha256: format!("sha256:{:x}", hasher.finalize()),
        tracked_file_count: capture.tracked_count,
        untracked_file_count: capture.untracked_count,
        ignored_file_count: capture.fingerprint.ignored_count,
        absent_tracked_paths: capture.fingerprint.absent,
    }
}

const MAX_WORKSPACE_FILES: usize = 100_000;
const MAX_WORKSPACE_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CapturedNode {
    path: PathBuf,
    mode: u32,
    digest: String,
    bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CaptureFingerprint {
    commit: String,
    tree: String,
    index_sha256: String,
    nodes: Vec<(PathBuf, u32, String)>,
    absent: Vec<PathBuf>,
    ignored_count: usize,
}

struct WorktreeCapture {
    fingerprint: CaptureFingerprint,
    nodes: Vec<CapturedNode>,
    tracked_count: usize,
    untracked_count: usize,
}

fn capture_worktree(
    cfg: &crate::config::Config,
    repository: &Path,
    keep_bytes: bool,
) -> Result<WorktreeCapture> {
    let commit = git_text(repository, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    let tree = git_text(repository, &["rev-parse", "--verify", "HEAD^{tree}"])?;
    let tracked = parse_git_paths(&git(repository, &["ls-files", "--cached", "-z"])?.stdout)?;
    let untracked = parse_git_paths(
        &git(
            repository,
            &["ls-files", "--others", "--exclude-standard", "-z"],
        )?
        .stdout,
    )?;
    let ignored = parse_git_paths(
        &git(
            repository,
            &[
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "-z",
            ],
        )?
        .stdout,
    )?;
    let tracked_set: std::collections::BTreeSet<_> = tracked.iter().cloned().collect();
    let mut paths = tracked_set.clone();
    paths.extend(untracked.iter().cloned());
    if paths.len() > MAX_WORKSPACE_FILES {
        bail!(
            "workspace has more than {MAX_WORKSPACE_FILES} files; narrow or ignore generated content first"
        );
    }

    let secret_paths: std::collections::BTreeSet<PathBuf> =
        crate::security::scan_secrets(cfg, repository)
            .into_iter()
            .filter_map(|path| path.strip_prefix(repository).ok().map(Path::to_path_buf))
            .collect();
    let mut nodes = Vec::with_capacity(paths.len());
    let mut absent = Vec::new();
    let mut total_bytes = 0u64;
    for relative in paths {
        validate_relative(&relative)?;
        if relative
            .components()
            .any(|component| component.as_os_str() == ".git")
        {
            bail!("workspace contains nested Git metadata; remove it before snapshotting");
        }
        if secret_paths.contains(&relative) {
            bail!(
                "workspace contains a secret-pattern path: {}",
                relative.display()
            );
        }
        match read_workspace_node(repository, &relative, keep_bytes)? {
            Some((mode, digest, bytes)) => {
                if let Some(bytes) = &bytes {
                    total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    if total_bytes > MAX_WORKSPACE_BYTES {
                        bail!("workspace snapshot exceeds the 1 GiB limit");
                    }
                }
                nodes.push(CapturedNode {
                    path: relative,
                    mode,
                    digest,
                    bytes,
                });
            }
            None if tracked_set.contains(&relative) => absent.push(relative),
            None => bail!("workspace changed while capturing an untracked file; retry the run"),
        }
    }
    nodes.sort_by(|a, b| a.path.cmp(&b.path));
    absent.sort();
    let ordered = nodes
        .iter()
        .map(|node| (node.path.clone(), node.mode, node.digest.clone()))
        .collect();
    let index_path = git_path(repository, "index")?;
    let index_sha256 = hash_regular_file(&index_path)?;
    let fingerprint = CaptureFingerprint {
        commit,
        tree,
        index_sha256,
        nodes: ordered,
        absent,
        ignored_count: ignored.len(),
    };
    Ok(WorktreeCapture {
        fingerprint,
        nodes,
        tracked_count: tracked.len(),
        untracked_count: untracked.len(),
    })
}

fn write_working_snapshot(
    repository: &Path,
    root: &Path,
    capture: WorktreeCapture,
) -> Result<WorkingSnapshot> {
    let baseline = root.join("baseline");
    let task = root.join("task");
    create_private_dir(&baseline)?;
    create_private_dir(&task)?;
    for node in &capture.nodes {
        let bytes = node
            .bytes
            .as_ref()
            .ok_or_else(|| anyhow!("snapshot content disappeared during capture"))?;
        write_snapshot_node(&baseline, &node.path, node.mode, bytes)?;
        write_snapshot_node(&task, &node.path, node.mode, bytes)?;
    }
    let fingerprint = fingerprint_from_capture(capture);
    Ok(WorkingSnapshot {
        repository: repository.to_path_buf(),
        commit: fingerprint.commit,
        tree: fingerprint.tree,
        index_sha256: fingerprint.index_sha256,
        baseline_path: baseline,
        path: task,
        content_sha256: fingerprint.content_sha256,
        tracked_file_count: fingerprint.tracked_file_count,
        untracked_file_count: fingerprint.untracked_file_count,
        ignored_file_count: fingerprint.ignored_file_count,
        absent_tracked_paths: fingerprint.absent_tracked_paths,
    })
}

#[allow(dead_code)]
fn snapshot_tree(
    repository: &Path,
    tree: &str,
    destination: &Path,
    commit: &str,
) -> Result<Snapshot> {
    let listing = git(repository, &["ls-tree", "-r", "-z", "--full-tree", tree])?;
    let mut files = Vec::new();
    let mut digest = Sha256::new();
    for entry in listing.stdout.split(|b| *b == 0).filter(|b| !b.is_empty()) {
        let separator = entry
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| anyhow!("Git returned a malformed tree entry"))?;
        let (header, remainder) = entry.split_at(separator);
        let path = &remainder[1..];
        let header = std::str::from_utf8(header)?;
        let mut fields = header.split_ascii_whitespace();
        let mode = fields.next().unwrap_or_default();
        let kind = fields.next().unwrap_or_default();
        let oid = fields.next().unwrap_or_default();
        if fields.next().is_some() || oid.is_empty() || kind != "blob" || mode == "160000" {
            bail!(
                "workspace contains a submodule or unsupported Git object; remove it before running an agent"
            );
        }
        let relative = os_path(path)?;
        validate_relative(&relative)?;
        let bytes = git(repository, &["cat-file", "blob", oid])?.stdout;
        if mode == "120000" {
            validate_symlink_target(&relative, &bytes)?;
        } else if mode != "100644" && mode != "100755" {
            bail!("workspace contains unsupported file mode {mode}");
        }
        digest.update((path.len() as u64).to_be_bytes());
        digest.update(path);
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(&bytes);
        files.push((relative, mode.to_owned(), bytes));
    }
    for (relative, mode, bytes) in files {
        let target = destination.join(relative);
        let parent = target
            .parent()
            .ok_or_else(|| anyhow!("invalid workspace path"))?;
        fs::create_dir_all(parent)?;
        set_dir_mode(parent)?;
        if mode == "120000" {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                std::os::unix::fs::symlink(std::ffi::OsString::from_vec(bytes), target)?;
            }
            #[cfg(not(unix))]
            {
                bail!("workspace symlinks are unsupported on this host");
            }
            #[cfg(unix)]
            continue;
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if mode == "100755" { 0o700 } else { 0o600 });
        }
        let mut file = options
            .open(&target)
            .with_context(|| format!("cannot create snapshot file {}", target.display()))?;
        file.write_all(&bytes)?;
    }
    Ok(Snapshot {
        repository: repository.to_path_buf(),
        commit: commit.to_owned(),
        tree: tree.to_owned(),
        path: destination.to_path_buf(),
        content_sha256: format!("sha256:{:x}", digest.finalize()),
    })
}

fn ensure_clean_repository(repository: &Path) -> Result<()> {
    let status = git(
        repository,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignore-submodules=none",
        ],
    )?;
    if !status.stdout.is_empty() {
        bail!("clean Git snapshot helper refuses dirty or untracked workspaces");
    }
    Ok(())
}

fn parse_git_paths(bytes: &[u8]) -> Result<Vec<PathBuf>> {
    bytes
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(os_path)
        .collect()
}

fn git_text(repository: &Path, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(git(repository, args)?.stdout)?
        .trim()
        .to_owned())
}

fn git_path(repository: &Path, value: &str) -> Result<PathBuf> {
    let path = PathBuf::from(git_text(repository, &["rev-parse", "--git-path", value])?);
    Ok(if path.is_absolute() {
        path
    } else {
        repository.join(path)
    })
}

#[allow(clippy::type_complexity)] // the tuple is the on-disk node shape shared across the module
fn read_workspace_node(
    root: &Path,
    relative: &Path,
    keep_bytes: bool,
) -> Result<Option<(u32, String, Option<Vec<u8>>)>> {
    let mut parent = root.to_path_buf();
    let components: Vec<_> = relative.components().collect();
    for component in components.iter().take(components.len().saturating_sub(1)) {
        let Component::Normal(name) = component else {
            bail!("unsafe workspace path");
        };
        parent.push(name);
        let metadata = fs::symlink_metadata(&parent)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!(
                "workspace path traverses a symlink or non-directory: {}",
                relative.display()
            );
        }
    }
    let filename = components
        .last()
        .and_then(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .ok_or_else(|| anyhow!("unsafe workspace path"))?;
    let path = parent.join(filename);
    let metadata = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata) => metadata,
    };
    let (mode, bytes) = if metadata.file_type().is_symlink() {
        let target = fs::read_link(&path)?;
        let bytes = target.as_os_str().as_encoded_bytes().to_vec();
        validate_symlink_target(relative, &bytes)?;
        (0o120000, bytes)
    } else if metadata.is_file() {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)?
        };
        #[cfg(not(unix))]
        let mut file = OpenOptions::new().read(true).open(&path)?;
        let before = file.metadata()?;
        if !before.is_file() || before.len() > MAX_WORKSPACE_BYTES {
            bail!(
                "workspace file is special or too large: {}",
                relative.display()
            );
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes)?;
        let after = file.metadata()?;
        #[cfg(unix)]
        let mode_changed = {
            use std::os::unix::fs::PermissionsExt;
            before.permissions().mode() & 0o777 != after.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode_changed = before.permissions().readonly() != after.permissions().readonly();
        if before.len() != after.len()
            || before.modified().ok() != after.modified().ok()
            || mode_changed
            || bytes.len() as u64 != after.len()
        {
            bail!(
                "workspace changed while reading {}; retry the run",
                relative.display()
            );
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            if after.permissions().mode() & 0o111 != 0 {
                0o100755
            } else {
                0o100644
            }
        };
        #[cfg(not(unix))]
        let mode = 0o100644;
        (mode, bytes)
    } else {
        bail!(
            "workspace contains a special file or submodule: {}",
            relative.display()
        );
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    Ok(Some((mode, digest, keep_bytes.then_some(bytes))))
}

fn write_snapshot_node(root: &Path, relative: &Path, mode: u32, bytes: &[u8]) -> Result<()> {
    let target = root.join(relative);
    let parent = target
        .parent()
        .ok_or_else(|| anyhow!("invalid workspace path"))?;
    create_private_tree(parent, root)?;
    if mode == 0o120000 {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            std::os::unix::fs::symlink(std::ffi::OsString::from_vec(bytes.to_vec()), target)?;
        }
        #[cfg(not(unix))]
        bail!("workspace symlinks are unsupported on this host");
    } else {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if mode & 0o111 != 0 { 0o700 } else { 0o600 });
        }
        options.open(target)?.write_all(bytes)?;
    }
    Ok(())
}

fn create_private_tree(path: &Path, root: &Path) -> Result<()> {
    if !path.starts_with(root) {
        bail!("snapshot path escaped its private root");
    }
    let relative = path.strip_prefix(root)?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            bail!("invalid snapshot directory path");
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                bail!("snapshot path is unsafe: {}", current.display())
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_private_dir(&current)?
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn hash_regular_file(path: &Path) -> Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("Git index is not a regular file");
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new().read(true).open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = std::io::Read::read(&mut file, &mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn git(repository: &Path, args: &[&str]) -> Result<Output> {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(repository)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "protocol.ext.allow=never",
        ])
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.excludesFile=/dev/null",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_CONFIG_COUNT");
    let output = command
        .output()
        .context("failed to run Git for workspace snapshot")?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        bail!("Git workspace inspection failed: {}", detail.trim());
    }
    Ok(output)
}

fn is_under_allowed_root(path: &Path, roots: &[PathBuf]) -> Result<bool> {
    for raw in roots {
        if let Ok(root) = fs::canonicalize(raw)
            && root.is_dir()
            && path.starts_with(root)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[allow(dead_code)]
fn validate_relative(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        bail!("workspace contains an unsafe path");
    }
    Ok(())
}

#[allow(dead_code)]
fn validate_symlink_target(path: &Path, target: &[u8]) -> Result<()> {
    let target = std::str::from_utf8(target).context("workspace symlink target is not UTF-8")?;
    if target.is_empty() || Path::new(target).is_absolute() || target.contains('\0') {
        bail!(
            "workspace contains an absolute or invalid symlink: {}",
            path.display()
        );
    }
    let mut depth = path
        .parent()
        .map_or(0, |parent| parent.components().count());
    for component in Path::new(target).components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => bail!(
                "workspace symlink escapes the private snapshot: {}",
                path.display()
            ),
        }
    }
    Ok(())
}

#[cfg(unix)]
#[allow(dead_code)]
fn os_path(bytes: &[u8]) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec())))
}

#[cfg(not(unix))]
fn os_path(bytes: &[u8]) -> Result<PathBuf> {
    Ok(PathBuf::from(std::str::from_utf8(bytes)?))
}

#[cfg(unix)]
#[allow(dead_code)]
fn create_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    Ok(())
}

#[cfg(unix)]
#[allow(dead_code)]
fn set_dir_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
#[allow(dead_code)]
fn set_dir_mode(_path: &Path) -> Result<()> {
    Ok(())
}

#[allow(dead_code)]
fn create_private_parents(path: &Path) -> Result<()> {
    let mut anchor = path;
    loop {
        match fs::symlink_metadata(anchor) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!(
                    "workspace snapshot parent is a symbolic link: {}",
                    anchor.display()
                );
            }
            Ok(metadata) if metadata.is_dir() => break,
            Ok(_) => bail!(
                "workspace snapshot parent is not a directory: {}",
                anchor.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                anchor = anchor.parent().ok_or_else(|| {
                    anyhow!("cannot find an existing parent for {}", path.display())
                })?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    let mut cursor = fs::canonicalize(anchor)?;
    let suffix = path
        .strip_prefix(anchor)
        .map_err(|_| anyhow!("workspace snapshot path cannot be normalized"))?;
    for component in suffix.components() {
        let Component::Normal(name) = component else {
            bail!("workspace snapshot path contains a non-normal component");
        };
        cursor.push(name);
        match fs::symlink_metadata(&cursor) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!(
                    "workspace snapshot path contains a symbolic link: {}",
                    cursor.display()
                );
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!(
                "workspace snapshot parent is not a directory: {}",
                cursor.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_private_dir(&cursor)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    set_dir_mode(&cursor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Temp(PathBuf);
    impl Temp {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "vmcrate-{label}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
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

    fn git_init(path: &Path) {
        fs::create_dir_all(path).unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.name", "Test"],
            vec!["config", "user.email", "test@example.invalid"],
        ] {
            let mut c = Command::new("git");
            c.arg("-C").arg(path).args(args);
            assert!(c.status().unwrap().success());
        }
    }
    fn commit(path: &Path) {
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(path)
                .args(["add", "-A"])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .arg("-C")
                .arg(path)
                .args(["commit", "-qm", "snapshot"])
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn clean_tracked_tree_becomes_private_snapshot_without_git_metadata() {
        let temp = Temp::new("workspace-clean");
        let repo = temp.0.join("repo");
        let out = temp.0.join("state/workspaces/run");
        git_init(&repo);
        fs::create_dir_all(repo.join("nested")).unwrap();
        fs::write(repo.join("nested/file"), "hello\n").unwrap();
        commit(&repo);
        let snap = create_snapshot(&repo, &out, std::slice::from_ref(&temp.0)).unwrap();
        assert_eq!(
            fs::read_to_string(out.join("nested/file")).unwrap(),
            "hello\n"
        );
        assert!(!out.join(".git").exists());
        assert_eq!(snap.repository, fs::canonicalize(&repo).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&out).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(out.join("nested/file"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn dirty_and_untracked_workspaces_are_rejected_before_snapshot_creation() {
        for untracked in [false, true] {
            let temp = Temp::new("workspace-dirty");
            let repo = temp.0.join("repo");
            git_init(&repo);
            fs::write(repo.join("file"), "one").unwrap();
            commit(&repo);
            if untracked {
                fs::write(repo.join("new"), "secret").unwrap();
            } else {
                fs::write(repo.join("file"), "two").unwrap();
            }
            let dest = temp.0.join("snapshot");
            assert!(create_snapshot(&repo, &dest, std::slice::from_ref(&temp.0)).is_err());
            assert!(!dest.exists());
        }
    }

    #[test]
    fn symlink_targets_must_remain_inside_snapshot() {
        validate_symlink_target(Path::new("dir/link"), b"../file").unwrap();
        assert!(validate_symlink_target(Path::new("link"), b"../../host-secret").is_err());
        assert!(validate_symlink_target(Path::new("link"), b"/etc/passwd").is_err());
    }
}
