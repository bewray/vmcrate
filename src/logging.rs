//! Operator-plane logging: `tracing` events go to stderr (level chosen by the
//! `-v`/`-q` flags or `RUST_LOG`) and to a daily-rotated file under the state
//! dir, plus a plain-text audit trail for security-relevant decisions.
//!
//! User-facing output stays in `ui` (the `[vmcrate] …` lines); this module is
//! diagnostics only. By default stderr shows warnings and errors, so scripted
//! use and pipes behave exactly as before; `-v` raises to debug, `-vv` to
//! trace, `-q` limits stderr to errors. Every written line passes through the
//! secret redaction filter (`secrets::redact`) before it leaves the process.

use anyhow::{Result, anyhow};
use jiff::ToSpan;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tracing_subscriber::Layer;
use tracing_subscriber::fmt::format::{Format, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// How many daily log files to keep under `<state_dir>/logs/`.
const LOG_RETENTION_DAYS: i64 = 14;

/// Where audit lines go; unset until `init` succeeds, `audit` then no-ops.
static AUDIT_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Structured guest/egress event stream; unset until `init`/`init_paths`.
static EVENTS_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Install the event/audit paths without installing a tracing subscriber.
/// The hidden runtime worker deliberately skips CLI logging initialization,
/// but its guest and egress events must still reach the shared log.
pub fn init_paths(state_dir: &Path) {
    let log_dir = state_dir.join("logs");
    if fs::create_dir_all(&log_dir).is_err() {
        return;
    }
    let _ = AUDIT_PATH.set(log_dir.join("audit.log"));
    let _ = EVENTS_PATH.set(log_dir.join("events.jsonl"));
}

/// The default event format, but every formatted line passes through the
/// secret redaction filter before reaching the writer.
#[derive(Default)]
struct RedactingFormat {
    inner: Format,
}

impl<S, N> FormatEvent<S, N> for RedactingFormat
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut buf = String::new();
        self.inner.format_event(ctx, Writer::new(&mut buf), event)?;
        writer.write_str(&crate::secrets::redact(&buf))
    }
}

/// Initialise the subscriber and the audit trail.
///
/// stderr level: `-q` → error, default → warn, `-v` → debug, `-vv` → trace;
/// `RUST_LOG` overrides the flags. The file layer always keeps the full debug
/// stream in `<state_dir>/logs/vmcrate.YYYY-MM-DD.log` (14-day retention).
/// A failure here only degrades logging — callers warn and continue.
pub fn init(verbose: u8, quiet: bool, state_dir: &Path) -> Result<()> {
    let log_dir = state_dir.join("logs");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&log_dir)?;
    prune_logs(&log_dir, LOG_RETENTION_DAYS)?;

    // The audit trail matters more than the debug stream: enable it first.
    init_paths(state_dir);

    let stderr_filter = match std::env::var("RUST_LOG") {
        Ok(v) if !v.trim().is_empty() => tracing_subscriber::EnvFilter::new(v),
        _ => {
            let level = if quiet {
                "error"
            } else {
                match verbose {
                    0 => "warn",
                    1 => "debug",
                    _ => "trace",
                }
            };
            tracing_subscriber::EnvFilter::new(format!("vmcrate={level}"))
        }
    };
    let stderr_layer = tracing_subscriber::fmt::layer()
        .event_format(RedactingFormat::default())
        .with_writer(std::io::stderr)
        .with_filter(stderr_filter);

    let appender = tracing_appender::rolling::RollingFileAppender::builder()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("vmcrate")
        .filename_suffix("log")
        .build(&log_dir)
        .map_err(|e| anyhow!("cannot open the rotating log in {}: {e}", log_dir.display()))?;
    let file_layer = tracing_subscriber::fmt::layer()
        .event_format(RedactingFormat::default())
        .with_writer(appender)
        .with_filter(tracing_subscriber::EnvFilter::new("vmcrate=debug"));

    // A second init (tests) is a no-op, not a panic.
    let _ = tracing_subscriber::registry()
        .with(stderr_layer)
        .with(file_layer)
        .try_init();
    Ok(())
}

/// Append one security-relevant decision to `logs/audit.log`:
/// `timestamp event subject detail` on a single line, redacted.
/// No-op until `init` succeeded (unit tests stay silent).
pub fn audit(event: &str, subject: &str, detail: &str) {
    let Some(path) = AUDIT_PATH.get() else {
        return;
    };
    let _ = append_audit_line(path, event, subject, detail);
}

/// The pure worker behind `audit` — testable against a temp file.
pub fn append_audit_line(path: &Path, event: &str, subject: &str, detail: &str) -> Result<()> {
    let ts = jiff::Zoned::now()
        .strftime("%Y-%m-%dT%H:%M:%S%z")
        .to_string();
    let line = format!("{ts} {event} {} {}\n", one_line(subject), one_line(detail));
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

/// Append one structured JSONL event (guest activity, egress decisions).
pub fn event(kind: &str, subject: &str, fields: &[(&str, &str)]) {
    let Some(path) = EVENTS_PATH.get() else {
        return;
    };
    let _ = append_event_line(path, kind, subject, fields);
}

/// The pure worker behind `event` — testable against a temp file.
const EVENTS_MAX_BYTES: u64 = 8 * 1024 * 1024;
static EVENTS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn append_event_line(
    path: &Path,
    kind: &str,
    subject: &str,
    fields: &[(&str, &str)],
) -> Result<()> {
    let mut object = serde_json::Map::new();
    object.insert(
        "ts".into(),
        jiff::Zoned::now()
            .strftime("%Y-%m-%dT%H:%M:%S%z")
            .to_string()
            .into(),
    );
    object.insert("epoch".into(), jiff::Timestamp::now().as_second().into());
    object.insert("kind".into(), kind.into());
    object.insert("subject".into(), crate::secrets::redact(subject).into());
    for (key, value) in fields {
        object.insert((*key).into(), crate::secrets::redact(value).into());
    }
    let line = serde_json::to_string(&object)?;
    let _guard = EVENTS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if fs::metadata(path).is_ok_and(|metadata| metadata.len() > EVENTS_MAX_BYTES) {
        let rotated = path.with_extension("jsonl.1");
        let _ = fs::remove_file(&rotated);
        let _ = fs::rename(path, &rotated);
    }
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true).mode(0o600);
    options.custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(path)?;
    let mut payload = line.into_bytes();
    payload.push(b'\n');
    file.write_all(&payload)?;
    Ok(())
}

/// Read at most `max_bytes` from the end of a log, dropping a partial first
/// line. Keeps `events`/`tui` bounded on large streams.
pub fn read_tail(path: &Path, max_bytes: u64) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(max_bytes).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if start == 0 {
        return Ok(text);
    }
    Ok(match text.find('\n') {
        Some(pos) => text[pos + 1..].to_string(),
        None => String::new(),
    })
}

/// Redacted, collapsed to a single line — audit lines must be greppable.
fn one_line(s: &str) -> String {
    crate::secrets::redact(s)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Delete rotated `vmcrate.YYYY-MM-DD.log` files older than `keep_days`.
/// Returns how many files were removed.
pub fn prune_logs(log_dir: &Path, keep_days: i64) -> Result<usize> {
    let cutoff = jiff::Zoned::now().date() - keep_days.days();
    let mut removed = 0;
    for entry in fs::read_dir(log_dir)? {
        let entry = entry?;
        let Some(date) = parse_log_date(&entry.file_name().to_string_lossy()) else {
            continue;
        };
        if date < cutoff {
            fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// `vmcrate.YYYY-MM-DD.log` → the civil date; anything else → None.
fn parse_log_date(name: &str) -> Option<jiff::civil::Date> {
    let rest = name.strip_prefix("vmcrate.")?.strip_suffix(".log")?;
    rest.parse::<jiff::civil::Date>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn tmp_dir(tag: &str) -> TempDir {
        // Never std::env::temp_dir(): on macOS it canonicalizes into a system
        // zone; test dirs live under ~/Dev and vanish on drop.
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        TempDir::new(&Path::new(&base).join("Dev"), &format!("vmcrate-log-{tag}"))
    }

    #[test]
    fn prune_removes_only_old_daily_files() {
        use jiff::ToSpan;
        let dir = tmp_dir("prune");
        fs::write(dir.join("vmcrate.2020-01-01.log"), "old").unwrap();
        fs::write(dir.join("vmcrate.2099-01-01.log"), "future").unwrap();
        fs::write(dir.join("sandbox-dev.log"), "vm log").unwrap();
        fs::write(dir.join("audit.log"), "audit").unwrap();
        // boundary files: exactly at the retention edge and just inside it
        let today = jiff::Zoned::now().date();
        let boundary = format!("vmcrate.{}.log", today - 14.days());
        let near_future = format!("vmcrate.{}.log", today + 10.days());
        fs::write(dir.join(&boundary), "boundary").unwrap();
        fs::write(dir.join(&near_future), "near future").unwrap();

        let removed = prune_logs(dir.path(), 14).unwrap();
        assert_eq!(removed, 1, "only the stale daily file goes");
        assert!(!dir.join("vmcrate.2020-01-01.log").exists());
        assert!(dir.join("vmcrate.2099-01-01.log").exists());
        assert!(dir.join("sandbox-dev.log").exists());
        assert!(dir.join("audit.log").exists());
        // the retention boundary itself and near-future files stay
        assert!(dir.join(&boundary).exists(), "{boundary}");
        assert!(dir.join(&near_future).exists(), "{near_future}");
    }

    #[test]
    fn audit_line_is_redacted_and_single_line() {
        crate::secrets::register("s3cr3t-value");
        let dir = tmp_dir("audit");
        let path = dir.join("audit.log");
        append_audit_line(
            &path,
            "secret_pushed",
            "sandbox-x",
            "value s3cr3t-value\nwith a newline pushed",
        )
        .unwrap();
        let s = fs::read_to_string(&path).unwrap();
        assert!(s.contains("secret_pushed sandbox-x"), "{s}");
        assert!(s.contains("***"), "{s}");
        assert!(!s.contains("s3cr3t-value"), "{s}");
        assert_eq!(s.lines().count(), 1, "{s}");
        // the first field is the ISO-looking timestamp
        assert!(s.split(' ').next().unwrap().contains('T'), "{s}");
    }

    #[test]
    fn event_line_is_json_and_redacted() {
        crate::secrets::register("s3cr3t-value");
        let dir = tmp_dir("event");
        let path = dir.join("events.jsonl");
        append_event_line(
            &path,
            "egress",
            "example.com:443",
            &[("decision", "denied"), ("reason", "token s3cr3t-value")],
        )
        .unwrap();
        let line = fs::read_to_string(&path).unwrap();
        let value: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(value["kind"], "egress");
        assert_eq!(value["subject"], "example.com:443");
        assert_eq!(value["decision"], "denied");
        assert!(value["reason"].as_str().unwrap().contains("***"));
        assert!(!line.contains("s3cr3t-value"));
        assert!(value["epoch"].is_i64());
    }

    #[test]
    fn audit_noops_before_init() {
        // no init() happened in this test process — must not panic or write
        let dir = tmp_dir("noop");
        audit("mount_denied", "/etc", "system zone");
        assert!(!dir.join("audit.log").exists());
    }
}
