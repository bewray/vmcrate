//! Diagnostic only: Windows directory opens and flushes on a disposable fixture.
#![cfg(windows)]

use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsRawHandle as _, RawHandle};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn FlushFileBuffers(file: RawHandle) -> i32;
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> io::Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "vmcrate-journal-dir-probe-{}-{nonce}",
            std::process::id()
        ));
        // Exclusive directory creation; no preexisting path is adopted.
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Remove only the two names this test can create inside its fixture.
        let _ = fs::remove_file(self.0.join("staged"));
        let _ = fs::remove_file(self.0.join("published"));
        let _ = fs::remove_dir(&self.0);
    }
}

fn outcome(result: io::Result<()>) -> Value {
    match result {
        Ok(()) => json!({"outcome": "ok"}),
        Err(err) => {
            json!({"outcome": "error", "raw_os_error": err.raw_os_error(), "message": err.to_string()})
        }
    }
}

fn directory_case(open: io::Result<File>) -> Value {
    match open {
        Ok(file) => {
            // SAFETY: a live File owns this valid handle for the entire call.
            let flushed = unsafe { FlushFileBuffers(file.as_raw_handle()) };
            let result = if flushed == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            };
            json!({"open": {"outcome": "ok"}, "flush_file_buffers": outcome(result)})
        }
        Err(err) => {
            json!({"open": outcome(Err(err)), "flush_file_buffers": {"outcome": "not_run"}})
        }
    }
}

fn open_dir(path: &Path, write: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[test]
fn journal_directory_open_and_flush_are_distinct_observations() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let parent = &fixture.0;
    let staged = parent.join("staged");
    let published = parent.join("published");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    file.write_all(b"ordinary journal-like payload\n")?;
    // Documented ordinary-file control, before the directory observations.
    file.sync_all()?;
    drop(file);
    fs::rename(staged, &published)?;
    assert_eq!(fs::read(&published)?, b"ordinary journal-like payload\n");

    let read_with_flag = directory_case(open_dir(parent, false));
    println!(
        "VMCRATE_WINDOWS_JOURNAL_PROBE {}",
        json!({
            "schema": 1,
            "platform": "windows",
            "regular_file_sync_and_visible_same_directory_rename": "ok",
            "bare_file_open": directory_case(File::open(parent)),
            "backup_semantics_read": read_with_flag,
            "backup_semantics_read_write": directory_case(open_dir(parent, true)),
            "power_loss_durability": "unproven"
        })
    );
    assert_eq!(read_with_flag["open"]["outcome"], "ok");
    // Do not require or assume a particular flush result on this filesystem.
    Ok(())
}
