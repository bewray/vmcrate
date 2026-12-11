//! `tui` — an interactive terminal dashboard over the CLI state.
//!
//! It renders a live list of VMs (state, IP, mounts) beside the recent
//! structured events, refreshing every few seconds. Keys: `q`/Esc quit,
//! `r` refresh, `j`/`k` (or arrows) move, `Enter` opens the selected VM's log
//! log, `a` returns to events.

#[path = "mascot.rs"]
mod mascot;

use crate::api;
use crate::ctx::Ctx;
use anyhow::{Context, Result, bail};
use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::style::{Attribute, SetAttribute};
use crossterm::terminal::{
    Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use std::io::{Write, stdout};
use std::time::{Duration, Instant};

/// Default refresh cadence; `--refresh` overrides it within 1-60 seconds.
const DEFAULT_REFRESH_SECS: u64 = 3;

/// Palette for the pixel-art banner: 0 transparent, 1 cream, 2 orange,
/// 3 dark, 4 grey, 5 white.
const PALETTE: [(u8, u8, u8); 6] = [
    (0, 0, 0),
    (242, 236, 226),
    (232, 84, 42),
    (36, 36, 36),
    (205, 197, 186),
    (253, 252, 250),
];

fn ansi_cell(top: u8, bottom: u8) -> String {
    let rgb = |index: u8| {
        let (r, g, b) = PALETTE[index as usize];
        format!("{r};{g};{b}")
    };
    match (top, bottom) {
        (0, 0) => " ".to_string(),
        (top, 0) => format!("\x1b[38;2;{}m▀\x1b[0m", rgb(top)),
        (0, bottom) => format!("\x1b[38;2;{}m▄\x1b[0m", rgb(bottom)),
        (top, bottom) if top == bottom => format!("\x1b[38;2;{}m█\x1b[0m", rgb(top)),
        (top, bottom) => format!("\x1b[38;2;{}m\x1b[48;2;{}m▀\x1b[0m", rgb(top), rgb(bottom)),
    }
}

fn mascot_lines() -> &'static [String] {
    static LINES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    LINES.get_or_init(|| {
        mascot::MASCOT
            .iter()
            .map(|row| {
                row.iter()
                    .map(|&(top, bottom)| ansi_cell(top, bottom))
                    .collect()
            })
            .collect()
    })
}

fn refresh_interval(requested: Option<u64>) -> Duration {
    Duration::from_secs(requested.unwrap_or(DEFAULT_REFRESH_SECS).clamp(1, 60))
}

/// Restores the terminal even when the loop exits early or panics.
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode().context("cannot switch the terminal to raw mode")?;
        execute!(stdout(), EnterAlternateScreen, Hide)
            .context("cannot enter the alternate screen")?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(stdout(), Show, LeaveAlternateScreen);
        let _ = disable_raw_mode();
    }
}

struct VmRow {
    name: String,
    state: String,
    ip: String,
    mounts: usize,
}

struct App {
    rows: Vec<VmRow>,
    events: Vec<String>,
    log_lines: Vec<String>,
    log_vm: Option<String>,
    selected: usize,
    refreshed: Instant,
    refresh: Duration,
    no_color: bool,
}

pub fn run(ctx: &Ctx, refresh: Option<u64>, vm: Option<String>, no_color: bool) -> Result<i32> {
    if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1
        || unsafe { libc::isatty(libc::STDOUT_FILENO) } != 1
    {
        bail!("the interactive dashboard requires a terminal on stdin and stdout");
    }
    let _guard = TerminalGuard::enter()?;
    let log_vm = vm
        .as_deref()
        .map(|raw| ctx.normalize_name(raw))
        .transpose()?;
    let mut app = App {
        rows: Vec::new(),
        events: Vec::new(),
        selected: 0,
        log_vm,
        log_lines: Vec::new(),
        refreshed: Instant::now(),
        refresh: refresh_interval(refresh),
        no_color,
    };
    app.refresh(ctx);
    let mut needs_draw = true;
    loop {
        let mut activity = false;
        if event::poll(Duration::from_millis(250))? {
            activity = true;
            match event::read()? {
                Event::Key(key) => match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                    KeyCode::Char('r') => app.refresh(ctx),
                    KeyCode::Char('j') | KeyCode::Down => {
                        if !app.rows.is_empty() {
                            app.selected = (app.selected + 1).min(app.rows.len() - 1);
                        }
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        app.selected = app.selected.saturating_sub(1);
                    }
                    KeyCode::Enter => {
                        app.log_vm = app.rows.get(app.selected).map(|row| row.name.clone());
                        app.refresh(ctx);
                    }
                    KeyCode::Char('a') => {
                        app.log_vm = None;
                        app.refresh(ctx);
                    }
                    _ => {}
                },
                Event::Resize(_, _) => {}
                _ => {}
            }
        }
        if app.refreshed.elapsed() >= app.refresh {
            app.refresh(ctx);
            activity = true;
        }
        if activity {
            needs_draw = true;
        }
        if needs_draw {
            app.draw()?;
            needs_draw = false;
        }
    }
    Ok(0)
}

impl App {
    fn refresh(&mut self, ctx: &Ctx) {
        self.rows = collect_rows(ctx);
        if self.selected >= self.rows.len() {
            self.selected = self.rows.len().saturating_sub(1);
        }
        self.events = collect_events(ctx, 60);
        self.log_lines = match &self.log_vm {
            Some(vm) => read_log_tail(ctx, vm, 60),
            None => Vec::new(),
        };
        self.refreshed = Instant::now();
    }

    fn draw(&self) -> Result<()> {
        let (width, height) = crossterm::terminal::size()?;
        let width = width as usize;
        let height = height as usize;
        let left_width = (width / 2).max(28).min(width.saturating_sub(1));
        let right_width = width.saturating_sub(left_width + 1);
        let mut out = stdout();
        execute!(out, MoveTo(0, 0), Clear(ClearType::All))?;

        let show_mascot = height >= 18 && width >= mascot::WIDTH + 2;
        if show_mascot {
            for line in mascot_lines() {
                write!(out, "{line}\r\n")?;
            }
        }
        write!(
            out,
            "vmcrate {} — q quit · r refresh · j/k move · Enter logs · a events\r\n",
            env!("CARGO_PKG_VERSION")
        )?;
        let right_title = match &self.log_vm {
            Some(vm) => format!("LOGS {vm}"),
            None => "EVENTS".to_string(),
        };
        let header = format!(
            "{:<lw$} {}",
            truncate("NAME / STATE / IP / MOUNTS", left_width),
            truncate(&right_title, right_width),
            lw = left_width
        );
        write!(out, "{header}\r\n")?;

        let body = if show_mascot {
            height.saturating_sub(mascot::HEIGHT + 3)
        } else {
            height.saturating_sub(3)
        };
        for index in 0..body {
            let row = self.rows.get(index);
            let left = row
                .map(|row| {
                    format!(
                        "{:<22} {:<8} {:<15} {}",
                        row.name,
                        row.state.to_uppercase(),
                        row.ip,
                        row.mounts
                    )
                })
                .unwrap_or_default();
            let right = if self.log_vm.is_some() {
                self.log_lines.get(index).cloned().unwrap_or_default()
            } else {
                self.events.get(index).cloned().unwrap_or_default()
            };
            let line = format!(
                "{:<lw$} {}",
                truncate(&left, left_width),
                truncate(&right, right_width),
                lw = left_width
            );
            if row.is_some() && index == self.selected {
                if self.no_color {
                    write!(out, "{}\r\n", truncate(&format!("> {line}"), width))?;
                } else {
                    execute!(out, SetAttribute(Attribute::Reverse))?;
                    write!(out, "{line}\r\n")?;
                    execute!(out, SetAttribute(Attribute::Reset))?;
                }
            } else {
                write!(out, "{line}\r\n")?;
            }
        }

        let view = self
            .log_vm
            .as_deref()
            .map(|vm| format!("logs {vm}"))
            .unwrap_or_else(|| "events".to_string());
        let footer = format!(
            "view: {view} · {} VM(s) · refreshed {}",
            self.rows.len(),
            jiff::Zoned::now().strftime("%H:%M:%S")
        );
        write!(out, "{}\r\n", truncate(&footer, width))?;
        out.flush()?;
        Ok(())
    }
}

fn collect_rows(ctx: &Ctx) -> Vec<VmRow> {
    let mut names = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&ctx.state.dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("conf") {
                continue;
            }
            if let Some(name) = path.file_stem().and_then(|value| value.to_str()) {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let cfg = ctx.config_for_vm(&name).ok();
            let state = cfg
                .as_ref()
                .and_then(|cfg| api::vm_state_checked(cfg, &name).ok().flatten())
                .unwrap_or_else(|| "?".to_string());
            let ip = cfg
                .as_ref()
                .filter(|_| state == "running")
                .and_then(|cfg| api::vm_ip(cfg, &name))
                .unwrap_or_default();
            let mounts = ctx.state.mounts_count(&name);
            VmRow {
                name,
                state,
                ip,
                mounts,
            }
        })
        .collect()
}

fn collect_events(ctx: &Ctx, limit: usize) -> Vec<String> {
    let path = ctx.state.dir.join("logs").join("events.jsonl");
    let Ok(source) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let mut lines: Vec<String> = Vec::new();
    for line in source.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let kind = value
            .get("kind")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let subject = value
            .get("subject")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let ts = value
            .get("ts")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let short = ts
            .split('T')
            .nth(1)
            .and_then(|rest| rest.get(..8))
            .unwrap_or(ts);
        lines.push(format!("{short} {kind} {subject}"));
    }
    let start = lines.len().saturating_sub(limit);
    lines.into_iter().skip(start).collect()
}

/// Tail of one VM's run log, for the `Enter` view.
fn read_log_tail(ctx: &Ctx, name: &str, limit: usize) -> Vec<String> {
    let path = ctx.state.log_file(name);
    let Ok(source) = crate::logging::read_tail(&path, 256 * 1024) else {
        return vec![format!("(no run log at {})", path.display())];
    };
    let lines: Vec<&str> = source.lines().collect();
    let start = lines.len().saturating_sub(limit);
    lines[start..]
        .iter()
        .map(|line| crate::ui::display_safe(line))
        .collect()
}

fn truncate(value: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let mut chars = value.chars();
    let mut out: String = chars.by_ref().take(width).collect();
    if chars.next().is_some() {
        out.pop();
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::truncate;

    #[test]
    fn mascot_cells_use_truecolor_blocks() {
        use super::ansi_cell;
        assert_eq!(ansi_cell(0, 0), " ");
        assert!(ansi_cell(1, 1).contains("█"));
        assert!(ansi_cell(2, 0).contains("▀"));
        assert!(ansi_cell(0, 2).contains("▄"));
    }

    #[test]
    fn refresh_interval_is_clamped() {
        use super::refresh_interval;
        assert_eq!(refresh_interval(None).as_secs(), 3);
        assert_eq!(refresh_interval(Some(0)).as_secs(), 1);
        assert_eq!(refresh_interval(Some(10)).as_secs(), 10);
        assert_eq!(refresh_interval(Some(999)).as_secs(), 60);
    }

    #[test]
    fn truncate_respects_width_and_marks_cut_text() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("0123456789", 5), "0123…");
        assert_eq!(truncate("abc", 0), "");
    }
}
