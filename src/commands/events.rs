//! `events` — search the structured guest/egress event stream.
//!
//! Events are appended as JSONL by `logging::event` (section `events.jsonl`
//! under the state dir). This command is the searchable monitoring surface:
//! filter by VM, kind, free text or a time window, and print either a compact
//! table or the raw JSON lines.

use crate::ctx::Ctx;
use anyhow::{Context, Result, bail};
use std::time::{SystemTime, UNIX_EPOCH};

/// One parsed event line from `logs/events.jsonl`.
#[derive(Debug, Clone)]
struct EventRecord {
    ts: String,
    epoch: i64,
    kind: String,
    subject: String,
    fields: serde_json::Map<String, serde_json::Value>,
    raw: String,
}

#[allow(clippy::too_many_arguments)]
/// Search and display recorded guest and egress events.
pub fn run(
    ctx: &Ctx,
    vm: Option<String>,
    kind: Option<String>,
    grep: Option<String>,
    since: Option<String>,
    limit: usize,
    json: bool,
) -> Result<i32> {
    if limit == 0 {
        bail!("--limit must be at least 1");
    }
    let since_secs = since.as_deref().map(parse_since).transpose()?;
    let path = ctx.state.dir.join("logs").join("events.jsonl");
    if !path.is_file() {
        eprintln!("no events recorded yet (expected {})", path.display());
        return Ok(0);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let source = crate::logging::read_tail(&path, 4 * 1024 * 1024)
        .with_context(|| format!("cannot read {}", path.display()))?;
    let mut matched: Vec<EventRecord> = Vec::new();
    for line in source.lines() {
        let Some(record) = parse_event(line) else {
            continue;
        };
        if !matches(
            &record,
            vm.as_deref(),
            kind.as_deref(),
            grep.as_deref(),
            since_secs,
            now,
        ) {
            continue;
        }
        matched.push(record);
    }
    let start = matched.len().saturating_sub(limit);
    for record in &matched[start..] {
        if json {
            println!("{}", record.raw);
        } else {
            println!("{} {:<18} {}", record.ts, record.kind, record.subject);
        }
    }
    Ok(0)
}

fn parse_event(line: &str) -> Option<EventRecord> {
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    Some(EventRecord {
        ts: object.get("ts")?.as_str()?.to_string(),
        epoch: object.get("epoch")?.as_i64()?,
        kind: object.get("kind")?.as_str()?.to_string(),
        subject: object
            .get("subject")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_string(),
        fields: object.clone(),
        raw: line.to_string(),
    })
}

fn matches(
    record: &EventRecord,
    vm: Option<&str>,
    kind: Option<&str>,
    grep: Option<&str>,
    since_secs: Option<i64>,
    now: i64,
) -> bool {
    if let Some(vm) = vm {
        let by_field = record.fields.get("vm").and_then(|value| value.as_str()) == Some(vm);
        if !by_field && !record.subject.contains(vm) {
            return false;
        }
    }
    if let Some(kind) = kind
        && !record.kind.contains(kind)
    {
        return false;
    }
    if let Some(grep) = grep
        && !record.raw.to_lowercase().contains(&grep.to_lowercase())
    {
        return false;
    }
    if let Some(window) = since_secs
        && now.saturating_sub(record.epoch) > window
    {
        return false;
    }
    true
}

/// Parse `30s`, `15m`, `2h`, `1d` into seconds.
pub fn parse_since(value: &str) -> Result<i64> {
    let value = value.trim();
    let (amount, unit) = value.split_at(value.len().checked_sub(1).context("empty --since value")?);
    let amount: i64 = amount
        .parse()
        .with_context(|| format!("invalid --since value '{value}'"))?;
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => bail!("--since expects a duration like 30s, 15m, 2h or 1d"),
    };
    Ok(amount * multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse() {
        assert_eq!(parse_since("30s").unwrap(), 30);
        assert_eq!(parse_since("15m").unwrap(), 900);
        assert_eq!(parse_since("2h").unwrap(), 7200);
        assert_eq!(parse_since("1d").unwrap(), 86400);
        assert!(parse_since("15").is_err());
        assert!(parse_since("5w").is_err());
    }

    #[test]
    fn events_filter_by_kind_vm_and_grep() {
        let line = r#"{"ts":"2026-01-01T00:00:00+0000","epoch":100,"kind":"egress","subject":"example.com:443","decision":"denied"}"#;
        let record = parse_event(line).unwrap();
        assert!(matches(&record, None, Some("egr"), None, None, 1000));
        assert!(matches(
            &record,
            Some("example.com"),
            None,
            None,
            None,
            1000
        ));
        assert!(matches(&record, None, None, Some("DENIED"), None, 1000));
        assert!(!matches(&record, Some("other"), None, None, None, 1000));
        assert!(!matches(&record, None, Some("guest"), None, None, 1000));
        assert!(!matches(&record, None, None, None, Some(10), 1000));
    }
}
