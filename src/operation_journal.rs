//! Private, bounded operation history for selected CLI lifecycle commands.
//!
//! These records describe command dispatch and return values only. They do
//! not prove that a VM changed state or that an interrupted operation is live.

use crate::backends::BackendKind;
use crate::state::State;
use anyhow::{Context, Result, anyhow, bail};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const FORMAT_VERSION: i64 = 1;
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const MAX_RECORD_BYTES: u64 = 16 * 1024;
const MAX_RECORDS_PER_VM: usize = 1024;
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Create,
    Start,
    Stop,
    Restart,
    Remove,
    Run,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Remove => "rm",
            Self::Run => "run",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Intent {
    action: Action,
    vm: String,
    backend: BackendKind,
}

impl Intent {
    pub(crate) fn new(action: Action, vm: String, backend: BackendKind) -> Self {
        Self {
            action,
            vm,
            backend,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultKind {
    Prepared,
    ReturnedSuccess,
    ReturnedNonzero,
    ReturnedError,
}

impl ResultKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::ReturnedSuccess => "returned_success",
            Self::ReturnedNonzero => "returned_nonzero",
            Self::ReturnedError => "returned_error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    format_version: i64,
    op_id: String,
    created_unix_ns: u128,
    action: String,
    vm: String,
    backend: String,
    result: String,
    exit_code: Option<i64>,
}

impl Record {
    fn value(&self) -> toml::Value {
        let mut table = toml::map::Map::new();
        table.insert("format_version".into(), self.format_version.into());
        table.insert("op_id".into(), self.op_id.clone().into());
        table.insert(
            "created_unix_ns".into(),
            self.created_unix_ns.to_string().into(),
        );
        table.insert("action".into(), self.action.clone().into());
        table.insert("vm".into(), self.vm.clone().into());
        table.insert("backend".into(), self.backend.clone().into());
        table.insert("result".into(), self.result.clone().into());
        if let Some(code) = self.exit_code {
            table.insert("exit_code".into(), code.into());
        }
        toml::Value::Table(table)
    }

    fn parse(text: &str) -> Result<Self> {
        let value: toml::Value = toml::from_str(text).context("invalid TOML record")?;
        let table = value
            .as_table()
            .ok_or_else(|| anyhow!("record is not a table"))?;
        let allowed = [
            "format_version",
            "op_id",
            "created_unix_ns",
            "action",
            "vm",
            "backend",
            "result",
            "exit_code",
        ];
        if table.keys().any(|key| !allowed.contains(&key.as_str())) {
            bail!("record contains an unknown field");
        }
        let string = |key: &str| -> Result<String> {
            table
                .get(key)
                .and_then(toml::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("record field {key} is invalid"))
        };
        let version = table
            .get("format_version")
            .and_then(toml::Value::as_integer)
            .ok_or_else(|| anyhow!("record version is invalid"))?;
        if version != FORMAT_VERSION {
            bail!("unsupported journal format version {version}");
        }
        let op_id = string("op_id")?;
        if !valid_id(&op_id) {
            bail!("record operation ID is invalid");
        }
        let created_unix_ns = string("created_unix_ns")?
            .parse::<u128>()
            .map_err(|_| anyhow!("record timestamp is invalid"))?;
        let action = string("action")?;
        if !["create", "start", "stop", "restart", "rm"].contains(&action.as_str()) {
            bail!("record action is invalid");
        }
        let vm = string("vm")?;
        crate::security::check_vm_name(&vm).context("record VM name is invalid")?;
        let backend = string("backend")?;
        // The allowlist tracks `BackendKind::parse`: the real kinds (tart,
        // vetu, hyperv, micro) plus the two reserved-but-parseable kinds
        // (avf, qemu). LEGACY_BACKENDS names the backends removed with the
        // microVM runtime (R0.4c): no build can write them anymore, but
        // journals recorded by older versions must still read back cleanly —
        // a finished record behind a removed backend stays valid history.
        const BACKENDS: [&str; 6] = ["tart", "vetu", "hyperv", "micro", "avf", "qemu"];
        const LEGACY_BACKENDS: [&str; 2] = ["openvmm", "microvm"];
        if !BACKENDS.contains(&backend.as_str()) && !LEGACY_BACKENDS.contains(&backend.as_str()) {
            bail!("record backend is invalid");
        }
        let result = string("result")?;
        if ![
            "prepared",
            "returned_success",
            "returned_nonzero",
            "returned_error",
        ]
        .contains(&result.as_str())
        {
            bail!("record result is invalid");
        }
        let exit_code = table
            .get("exit_code")
            .map(|value| {
                value
                    .as_integer()
                    .ok_or_else(|| anyhow!("record exit code is invalid"))
            })
            .transpose()?;
        match result.as_str() {
            "prepared" | "returned_error" if exit_code.is_some() => {
                bail!("record exit code is inconsistent")
            }
            "returned_success" if exit_code != Some(0) => bail!("record exit code is inconsistent"),
            "returned_nonzero" if exit_code.is_none_or(|code| code == 0) => {
                bail!("record exit code is inconsistent")
            }
            _ => {}
        }
        Ok(Self {
            format_version: version,
            op_id,
            created_unix_ns,
            action,
            vm,
            backend,
            result,
            exit_code,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JournalObservation {
    Clean,
    Unfinished,
    Invalid,
    Unavailable,
}

pub(crate) fn read_for_vm(state: &State, name: &str) -> JournalObservation {
    if crate::security::check_vm_name(name).is_err() {
        return JournalObservation::Invalid;
    }
    let root = state.dir.join("operation-journal");
    match inspect_dir(&root) {
        Ok(false) => return JournalObservation::Clean,
        Err(_) => return JournalObservation::Unavailable,
        Ok(true) => {}
    }
    let dir = root.join(name);
    match inspect_dir(&dir) {
        Ok(false) => return JournalObservation::Clean,
        Err(_) => return JournalObservation::Unavailable,
        Ok(true) => {}
    }
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(_) => return JournalObservation::Unavailable,
    };
    let mut count = 0;
    let mut unfinished = false;
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => return JournalObservation::Unavailable,
        };
        let file_name = entry.file_name();
        // A `.tmp-*` file is a finalization leftover, not a corrupt record; a
        // crash between creating and renaming the temp must not poison the VM.
        if file_name.as_encoded_bytes().starts_with(b".tmp-") {
            continue;
        }
        let Some(file_name) = file_name.to_str() else {
            return JournalObservation::Invalid;
        };
        count += 1;
        if count > MAX_RECORDS_PER_VM {
            return JournalObservation::Invalid;
        }
        let Some(id) = file_name.strip_suffix(".toml") else {
            return JournalObservation::Invalid;
        };
        if !valid_id(id) {
            return JournalObservation::Invalid;
        }
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => return JournalObservation::Unavailable,
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_RECORD_BYTES
        {
            return JournalObservation::Invalid;
        }
        if check_mode(&metadata, FILE_MODE).is_err() {
            return JournalObservation::Invalid;
        }
        let file = match open_read_record(&path) {
            Ok(file) => file,
            Err(_) => return JournalObservation::Unavailable,
        };
        if check_read_file(&file, &path, &metadata).is_err() {
            return JournalObservation::Invalid;
        }
        let mut text = String::new();
        if file
            .take(MAX_RECORD_BYTES + 1)
            .read_to_string(&mut text)
            .is_err()
        {
            return JournalObservation::Unavailable;
        }
        if text.len() as u64 > MAX_RECORD_BYTES {
            return JournalObservation::Invalid;
        }
        let record = match Record::parse(&text) {
            Ok(record) => record,
            Err(_) => return JournalObservation::Invalid,
        };
        if record.op_id != id || record.vm != name {
            return JournalObservation::Invalid;
        }
        unfinished |= record.result == "prepared";
    }
    if unfinished {
        JournalObservation::Unfinished
    } else {
        JournalObservation::Clean
    }
}

pub(crate) struct Handle {
    path: PathBuf,
    record: Record,
}

pub(crate) fn prepare(state: &State, intent: Intent) -> Result<Handle> {
    // A directory-flush probe alone cannot establish private, durable
    // journal writes on Windows. Refuse before inspecting or changing state.
    if cfg!(windows) {
        return Err(std::io::Error::new(
            ErrorKind::Unsupported,
            "operation journal writes are not supported on Windows: private, durable storage is unavailable",
        )
        .into());
    }
    crate::security::check_vm_name(&intent.vm)?;
    let dir = vm_dir(state, &intent.vm)?;
    prune_old_records(&dir);
    let created_unix_ns = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let id = format!(
        "{:x}-{:x}-{:x}",
        std::process::id(),
        created_unix_ns,
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    );
    let path = dir.join(format!("{id}.toml"));
    let record = Record {
        format_version: FORMAT_VERSION,
        op_id: id,
        created_unix_ns,
        action: intent.action.as_str().into(),
        vm: intent.vm,
        backend: intent.backend.as_conf().into(),
        result: ResultKind::Prepared.as_str().into(),
        exit_code: None,
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode_if_unix(FILE_MODE)
        .open(&path)
        .with_context(|| format!("cannot reserve operation journal record {}", path.display()))?;
    let encoded = toml::to_string(&record.value())?;
    if let Err(error) = write_sync(&mut file, encoded.as_bytes()) {
        // Keep the reserved file as evidence of an incomplete journal write.
        return Err(error).context("cannot write prepared operation journal record");
    }
    check_file(&file, &path)?;
    Ok(Handle { path, record })
}

impl Handle {
    pub(crate) fn finish(mut self, code: Option<i32>) -> Result<()> {
        let (result, exit_code) = match code {
            None => (ResultKind::ReturnedError, None),
            Some(0) => (ResultKind::ReturnedSuccess, Some(0)),
            Some(code) => (ResultKind::ReturnedNonzero, Some(i64::from(code))),
        };
        self.record.result = result.as_str().into();
        self.record.exit_code = exit_code;
        atomic_replace(&self.path, &toml::to_string(&self.record.value())?)
    }
}

fn vm_dir(state: &State, name: &str) -> Result<PathBuf> {
    let root = state.dir.join("operation-journal");
    ensure_dir(&root)?;
    let dir = root.join(name);
    ensure_dir(&dir)?;
    Ok(dir)
}

fn ensure_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!(
                    "operation journal path is not a real directory: {}",
                    path.display()
                );
            }
            check_mode(&meta, DIR_MODE)?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            create_dir(path)?;
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!(
                    "operation journal path is not a real directory: {}",
                    path.display()
                );
            }
            check_mode(&meta, DIR_MODE)?;
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("cannot inspect operation journal path {}", path.display())
            });
        }
    }
    Ok(())
}

fn inspect_dir(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!("operation journal path is not a real directory");
            }
            check_mode(&meta, DIR_MODE)?;
            Ok(true)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn create_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(DIR_MODE);
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e.into()),
    }
}
#[cfg(not(unix))]
fn create_dir(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
fn check_mode(metadata: &fs::Metadata, expected: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mode = metadata.mode() & 0o777;
    if mode & 0o077 != 0 || mode & 0o700 != expected {
        bail!("operation journal path is not private");
    }
    Ok(())
}
#[cfg(not(unix))]
fn check_mode(_metadata: &fs::Metadata, _expected: u32) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
trait OpenModeExt {
    fn mode_if_unix(&mut self, mode: u32) -> &mut Self;
}
#[cfg(unix)]
impl OpenModeExt for OpenOptions {
    fn mode_if_unix(&mut self, mode: u32) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(mode)
    }
}
#[cfg(not(unix))]
trait OpenModeExt {
    fn mode_if_unix(&mut self, _mode: u32) -> &mut Self;
}
#[cfg(not(unix))]
impl OpenModeExt for OpenOptions {
    fn mode_if_unix(&mut self, _mode: u32) -> &mut Self {
        self
    }
}

fn check_file(file: &File, path: &Path) -> Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("operation journal path is not a regular file");
    }
    check_mode(&meta, FILE_MODE)?;
    let path_meta = fs::symlink_metadata(path)?;
    if path_meta.file_type().is_symlink() || !path_meta.is_file() {
        bail!("operation journal path is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (path_meta.dev(), path_meta.ino()) {
            bail!("operation journal file changed during open");
        }
    }
    Ok(())
}

fn check_read_file(file: &File, path: &Path, initial: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        if (opened.dev(), opened.ino()) != (initial.dev(), initial.ino()) {
            bail!("operation journal file changed while opening");
        }
    }
    #[cfg(not(unix))]
    let _ = initial;
    check_file(file, path)
}

#[cfg(unix)]
fn open_read_record(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("cannot open operation journal record {}", path.display()))
}

#[cfg(not(unix))]
fn open_read_record(path: &Path) -> Result<File> {
    File::open(path)
        .with_context(|| format!("cannot open operation journal record {}", path.display()))
}

fn write_sync(file: &mut File, bytes: &[u8]) -> Result<()> {
    file.write_all(bytes)
        .context("cannot write journal file bytes")?;
    file.sync_all().context("cannot sync journal file bytes")?;
    Ok(())
}

fn atomic_replace(path: &Path, content: &str) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("operation journal path has no parent"))?;
    // Record names are globally unique ({pid}-{unix_ns}-{counter}); deriving
    // the temp name from the record stem keeps concurrent processes finishing
    // records in the same directory from colliding on one temp file.
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| anyhow!("operation journal path has no valid file name"))?;
    let temp = parent.join(format!(".tmp-{stem}"));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode_if_unix(FILE_MODE)
            .open(&temp)
            .with_context(|| {
                format!("cannot reserve temporary journal record {}", temp.display())
            })?;
        write_sync(&mut file, content.as_bytes()).with_context(|| {
            format!("cannot persist temporary journal record {}", temp.display())
        })?;
        check_file(&file, &temp).with_context(|| {
            format!("cannot verify temporary journal record {}", temp.display())
        })?;
        drop(file);
        fs::rename(&temp, path).with_context(|| {
            format!(
                "cannot atomically rename operation journal record {}",
                path.display()
            )
        })?;
        File::open(parent)
            .with_context(|| {
                format!(
                    "cannot open operation journal parent directory after rename: {}",
                    parent.display()
                )
            })?
            .sync_all()
            .with_context(|| {
                format!(
                    "cannot sync operation journal parent directory after rename: {}",
                    parent.display()
                )
            })?;
        Ok(())
    })();
    if result.is_err() {
        // Best-effort: never leave an orphaned temp that would poison reads.
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Keep the per-VM journal bounded: once the directory approaches the
/// read-time cap, drop the oldest records. Best-effort — pruning must never
/// fail the operation it precedes.
fn prune_old_records(dir: &Path) {
    const KEEP: usize = MAX_RECORDS_PER_VM - 16;
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut records: Vec<_> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".toml"))
        .collect();
    if records.len() < MAX_RECORDS_PER_VM {
        return;
    }
    records.sort_by_key(|entry| entry.metadata().and_then(|m| m.modified()).ok());
    let excess = records.len().saturating_sub(KEEP);
    for entry in records.into_iter().take(excess) {
        let _ = fs::remove_file(entry.path());
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[cfg(windows)]
    #[test]
    fn windows_prepare_refuses_before_creating_or_modifying_journal() {
        let root = TempDir::new(&std::env::temp_dir(), "journal-windows-unsupported");
        let state = State::new(root.path());
        let journal = root.path().join("operation-journal");
        let sentinel = root.path().join("retained");
        fs::write(&sentinel, b"outside journal").unwrap();
        let check_refusal = || {
            let intent = Intent::new(Action::Start, "vm-one".into(), BackendKind::HyperV);
            let error = prepare(&state, intent).err().expect("prepare must refuse");
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                ErrorKind::Unsupported
            );
            assert!(error.to_string().contains("not supported on Windows"));
        };

        check_refusal();
        assert!(!journal.exists());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
        assert_eq!(fs::read(&sentinel).unwrap(), b"outside journal");

        fs::create_dir(&journal).unwrap();
        let retained = journal.join("retained");
        fs::write(&retained, b"existing journal data").unwrap();
        check_refusal();
        assert_eq!(fs::read_dir(&journal).unwrap().count(), 1);
        assert_eq!(fs::read(&retained).unwrap(), b"existing journal data");
        assert_eq!(fs::read(&sentinel).unwrap(), b"outside journal");
    }

    // The positive prepare/finalize fixtures exercise the Unix writer.
    #[cfg(unix)]
    #[test]
    fn prepared_and_final_records_are_observed_by_vm() {
        let root = TempDir::new(&std::env::temp_dir(), "operation-journal");
        let state = State::new(root.path());
        let handle = prepare(
            &state,
            Intent::new(Action::Start, "vm-one".into(), BackendKind::Tart),
        )
        .unwrap();
        assert_eq!(
            read_for_vm(&state, "vm-one"),
            JournalObservation::Unfinished
        );
        handle.finish(Some(0)).unwrap();
        assert_eq!(read_for_vm(&state, "vm-one"), JournalObservation::Clean);
    }

    #[test]
    fn invalid_records_are_not_clean() {
        let root = TempDir::new(&std::env::temp_dir(), "operation-journal-invalid");
        let state = State::new(root.path());
        let dir = vm_dir(&state, "vm-two").unwrap();
        let mut record = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode_if_unix(FILE_MODE)
            .open(dir.join("a1-1.toml"))
            .unwrap();
        record.write_all(b"not = [ valid").unwrap();
        drop(record);
        assert_eq!(read_for_vm(&state, "vm-two"), JournalObservation::Invalid);
    }

    #[cfg(unix)]
    #[test]
    fn orphaned_temp_files_do_not_invalidate_the_journal() {
        let root = TempDir::new(&std::env::temp_dir(), "operation-journal-temp");
        let state = State::new(root.path());
        let handle = prepare(
            &state,
            Intent::new(Action::Start, "vm-six".into(), BackendKind::Tart),
        )
        .unwrap();
        let dir = handle.path.parent().unwrap().to_path_buf();
        handle.finish(Some(0)).unwrap();
        // A crash between creating and renaming the finalization temp must not
        // poison the VM's journal.
        fs::write(dir.join(".tmp-deadbeef"), "partial").unwrap();
        assert_eq!(read_for_vm(&state, "vm-six"), JournalObservation::Clean);
    }

    #[test]
    fn pruning_keeps_the_journal_below_the_read_cap() {
        let root = TempDir::new(&std::env::temp_dir(), "operation-journal-prune");
        let state = State::new(root.path());
        let dir = state.dir.join("operation-journal").join("vm-prune");
        fs::create_dir_all(&dir).unwrap();
        for index in 0..MAX_RECORDS_PER_VM + 1 {
            fs::write(dir.join(format!("{index:016x}.toml")), "").unwrap();
        }
        prune_old_records(&dir);
        let remaining = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".toml"))
            .count();
        assert!(
            remaining <= MAX_RECORDS_PER_VM - 16,
            "expected pruning to leave room, found {remaining}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn stray_non_toml_entry_is_still_invalid() {
        let root = TempDir::new(&std::env::temp_dir(), "operation-journal-nontoml");
        let state = State::new(root.path());
        let handle = prepare(
            &state,
            Intent::new(Action::Stop, "vm-eight".into(), BackendKind::Vetu),
        )
        .unwrap();
        let dir = handle.path.parent().unwrap().to_path_buf();
        handle.finish(Some(0)).unwrap();
        fs::write(dir.join("stray.txt"), "x").unwrap();
        // Only `.tmp-*` leftovers are ignored; other unexpected files are still
        // treated as corruption.
        assert_eq!(read_for_vm(&state, "vm-eight"), JournalObservation::Invalid);
    }

    #[cfg(unix)]
    #[test]
    fn finalization_leaves_no_temp_files() {
        let root = TempDir::new(&std::env::temp_dir(), "operation-journal-finalize");
        let state = State::new(root.path());
        let handle = prepare(
            &state,
            Intent::new(Action::Start, "vm-seven".into(), BackendKind::Tart),
        )
        .unwrap();
        let dir = handle.path.parent().unwrap().to_path_buf();
        handle.finish(Some(0)).unwrap();
        let temps: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(temps.is_empty(), "leftover temp files: {temps:?}");
        assert_eq!(read_for_vm(&state, "vm-seven"), JournalObservation::Clean);
    }

    #[test]
    fn atomic_replace_reports_rename_failure_without_removing_destination() {
        let root = TempDir::new(&std::env::temp_dir(), "operation-journal-rename");
        let destination = root.path().join("occupied.toml");
        fs::create_dir(&destination).unwrap();
        let marker = destination.join("retained");
        fs::write(&marker, b"keep").unwrap();

        let error = atomic_replace(&destination, "unused").unwrap_err();

        assert!(error.to_string().contains("cannot atomically rename"));
        assert!(error.downcast_ref::<std::io::Error>().is_some());
        assert_eq!(fs::read(marker).unwrap(), b"keep");
        assert!(!root.path().join(".tmp-occupied").exists());
    }

    #[cfg(unix)]
    #[test]
    fn command_outcomes_are_saved_without_error_text() {
        let root = TempDir::new(&std::env::temp_dir(), "operation-journal-outcomes");
        let state = State::new(root.path());
        let handle = prepare(
            &state,
            Intent::new(Action::Remove, "vm-three".into(), BackendKind::Tart),
        )
        .unwrap();
        let path = handle.path.clone();
        handle.finish(Some(7)).unwrap();
        let record = Record::parse(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(record.result, "returned_nonzero");
        assert_eq!(record.exit_code, Some(7));
        assert_eq!(read_for_vm(&state, "vm-three"), JournalObservation::Clean);
    }

    #[cfg(unix)]
    #[test]
    fn returned_error_is_terminal_but_not_a_failure_claim() {
        let root = TempDir::new(&std::env::temp_dir(), "operation-journal-error");
        let state = State::new(root.path());
        let handle = prepare(
            &state,
            Intent::new(Action::Stop, "vm-four".into(), BackendKind::Vetu),
        )
        .unwrap();
        let path = handle.path.clone();
        handle.finish(None).unwrap();
        let record = Record::parse(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(record.result, "returned_error");
        assert_eq!(record.exit_code, None);
        assert_eq!(read_for_vm(&state, "vm-four"), JournalObservation::Clean);
    }

    /// R0.4c: the backend kinds removed with the microVM runtime can no
    /// longer be written, but journals recorded by older builds must still
    /// parse — a finished record naming a removed backend stays valid
    /// history instead of reading as corruption.
    #[test]
    fn legacy_removed_backend_records_still_parse() {
        let record_for = |backend: &str| {
            format!(
                "format_version = 1\n\
                 op_id = 'abc123'\n\
                 created_unix_ns = '1727000000000000000'\n\
                 action = 'stop'\n\
                 vm = 'vm-legacy'\n\
                 backend = '{backend}'\n\
                 result = 'returned_success'\n\
                 exit_code = 0\n"
            )
        };
        for backend in ["openvmm", "microvm"] {
            let record = Record::parse(&record_for(backend)).unwrap();
            assert_eq!(record.backend, backend);
            assert_eq!(record.result, "returned_success");
            assert_eq!(record.exit_code, Some(0));
        }
        // genuinely unknown backends stay invalid
        assert!(Record::parse(&record_for("nonsense")).is_err());
    }

    #[test]
    #[cfg(all(test, unix))]
    fn reader_rejects_symlink_and_fifo_records_without_blocking() {
        use std::os::unix::fs::PermissionsExt;

        let root = TempDir::new(&std::env::temp_dir(), "operation-journal-special");
        let state = State::new(root.path());
        let vm_dir = root.join("operation-journal/vm-five");
        fs::create_dir_all(&vm_dir).unwrap();
        fs::set_permissions(
            vm_dir.parent().unwrap(),
            fs::Permissions::from_mode(DIR_MODE),
        )
        .unwrap();
        fs::set_permissions(&vm_dir, fs::Permissions::from_mode(DIR_MODE)).unwrap();

        let symlink_path = vm_dir.join("a-1.toml");
        let target = root.join("outside.toml");
        fs::write(&target, "harmless = true").unwrap();
        std::os::unix::fs::symlink(&target, &symlink_path).unwrap();
        assert_eq!(read_for_vm(&state, "vm-five"), JournalObservation::Invalid);
        fs::remove_file(&symlink_path).unwrap();

        let fifo_path = vm_dir.join("b-2.toml");
        let c_path = std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        let status = unsafe { libc::mkfifo(c_path.as_ptr(), FILE_MODE as libc::mode_t) };
        assert_eq!(
            status,
            0,
            "mkfifo failed: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(read_for_vm(&state, "vm-five"), JournalObservation::Invalid);
    }
}
