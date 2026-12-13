//! `tui` — an interactive terminal dashboard over the CLI state.
//!
//! It renders a live list of VMs (state, backend, machine mode, IP, mounts)
//! beside the recent structured events, refreshing every few seconds. Keys: `q`/Esc quit,
//! `r` refresh, `j`/`k` (or arrows) move, `Enter` opens the selected VM's log
//! log, `a` returns to events.

use crate::api;
use crate::ctx::Ctx;
use anyhow::{Context, Result, bail};
use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::style::{Attribute, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{
    Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
#[cfg(not(unix))]
use std::io::{self as io};
use std::io::{Write, stdout};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Default refresh cadence; `--refresh` overrides it within 1-60 seconds.
const DEFAULT_REFRESH_SECS: u64 = 3;
const BACKDROP: &str = include_str!("../../docs/assets/tui-bg.txt");
const BACKDROP_WIDTH: usize = 70;
const BACKDROP_HEIGHT: usize = 30;

/// Color constants used by the terminal dashboard.
pub mod theme {
    use crossterm::style::Color;
    /// Warm highlight color for active selections and running states.
    pub const ACCENT: Color = Color::Rgb {
        r: 217,
        g: 119,
        b: 87,
    };
    /// Primary foreground color.
    pub const TEXT: Color = Color::Rgb {
        r: 236,
        g: 230,
        b: 220,
    };
    /// Secondary foreground color.
    pub const MUTED: Color = Color::Rgb {
        r: 120,
        g: 113,
        b: 108,
    };
    /// Low emphasis foreground color.
    pub const DIM: Color = Color::Rgb {
        r: 95,
        g: 88,
        b: 82,
    };
}

/// Color used to distinguish running VMs from other states.
pub fn state_color(state: &str) -> crossterm::style::Color {
    if state.eq_ignore_ascii_case("running") {
        theme::ACCENT
    } else {
        theme::MUTED
    }
}
/// Prefix marker for the selected row.
pub fn selection_prefix(selected: bool) -> &'static str {
    if selected { "▸ " } else { "  " }
}
/// Width reserved for a separator after its content.
pub fn separator_width(content_width: usize) -> usize {
    content_width
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Width allocation for the dashboard's two panes.
pub struct PaneWidths {
    /// Width of the VM list pane.
    pub left: usize,
    /// Column position of the divider, when the layout has two panes.
    pub divider: Option<usize>,
    /// Width of the event or log pane.
    pub right: usize,
}

/// Divide a terminal width into VM and detail panes.
pub fn pane_widths(width: usize) -> PaneWidths {
    if width < 80 {
        return PaneWidths {
            left: width,
            divider: None,
            right: 0,
        };
    }
    let left = 58.min(width / 2).min(width.saturating_sub(40));
    PaneWidths {
        left,
        divider: Some(left),
        right: width.saturating_sub(left + 1),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Width allocation for columns in the VM list.
pub struct ColumnWidths {
    /// VM name column width.
    pub name: usize,
    /// State column width.
    pub state: usize,
    /// Backend column width.
    pub backend: usize,
    /// VM mode column width.
    pub mode: usize,
    /// IP address column width.
    pub ip: usize,
    /// Mount count column width.
    pub mounts: usize,
}

/// Fit VM list columns within the left pane width.
pub fn column_widths(left: usize) -> ColumnWidths {
    // Two marker cells and five separators are part of the pane budget.
    let mut room = left.saturating_sub(2 + 5 + 12);
    let mut take = |wanted: usize| {
        let n = wanted.min(room);
        room -= n;
        n
    };
    let state = take(9);
    let backend = take(8);
    let mode = take(6);
    let ip = take(15);
    let mounts = take(7);
    ColumnWidths {
        name: 12 + room,
        state,
        backend,
        mode,
        ip,
        mounts,
    }
}

/// Return a moving character window, wrapping the offset within the value.
pub fn sliding_window(value: &str, visible: usize, offset: usize) -> String {
    if visible == 0 {
        return String::new();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= visible {
        return value.to_string();
    }
    let max_offset = chars.len().saturating_sub(visible);
    let start = offset % max_offset.max(1);
    chars[start..start + visible].iter().collect()
}

/// Truncate text to a character width, using an ellipsis when needed.
pub fn truncate(value: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= width {
        return value.to_string();
    }
    if width == 1 {
        return "…".to_string();
    }
    chars[..width - 1].iter().collect::<String>() + "…"
}

/// Center the backdrop horizontally and within the dashboard body vertically.
pub fn backdrop_offset(width: usize, height: usize) -> (usize, usize) {
    if !backdrop_fits(height) {
        return (width.saturating_sub(BACKDROP_WIDTH) / 2, 3);
    }
    let body_height = height.saturating_sub(4);
    let y_start = 3 + body_height.saturating_sub(BACKDROP_HEIGHT) / 2;
    (width.saturating_sub(BACKDROP_WIDTH) / 2, y_start)
}

/// Whether the terminal is tall enough to show the full backdrop.
pub fn backdrop_fits(height: usize) -> bool {
    height >= BACKDROP_HEIGHT + 4
}

/// Normalize unknown state labels for display.
pub fn state_text(state: &str) -> &str {
    if state == "?" || state.eq_ignore_ascii_case("unknown") {
        "UNKNOWN"
    } else {
        state
    }
}

/// Whether the backdrop is visible without a selected VM log or active filter.
pub fn backdrop_visible(has_log: bool, filter: &str) -> bool {
    !has_log && filter.is_empty()
}

/// Whether the divider is visible at a terminal row.
pub fn divider_visible(log_open: bool, y: usize, height: usize) -> bool {
    log_open && y >= 3 && y < height.saturating_sub(1)
}

/// Whether the TUI was started inside tmux.
pub fn inside_tmux() -> bool {
    tmux_env_present(std::env::var_os("TMUX").as_deref())
}
/// Test the environment value used to detect tmux.
pub fn tmux_env_present(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some()
}

/// Keep only the most recent command output lines.
pub fn output_tail(output: &str) -> Vec<String> {
    let lines: Vec<_> = output.lines().map(str::to_owned).collect();
    let start = lines.len().saturating_sub(200);
    lines.into_iter().skip(start).collect()
}

/// Result of handling a key in the command prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandInputAction {
    /// Input text changed.
    Changed,
    /// Prompt was cancelled.
    Cancel,
    /// Command was submitted.
    Submit,
    /// Previous history entry selected.
    Previous,
    /// Next history entry selected.
    Next,
    /// Key had no effect.
    Ignored,
}

/// Apply a key to command input. History navigation updates the input in place.
pub fn command_input_key(
    input: &mut String,
    history: &[String],
    history_index: &mut Option<usize>,
    key: KeyCode,
) -> CommandInputAction {
    match key {
        KeyCode::Esc => CommandInputAction::Cancel,
        KeyCode::Enter => CommandInputAction::Submit,
        KeyCode::Backspace => {
            input.pop();
            *history_index = None;
            CommandInputAction::Changed
        }
        KeyCode::Up => {
            if history.is_empty() {
                return CommandInputAction::Ignored;
            }
            let i = history_index.map_or(history.len() - 1, |i| i.saturating_sub(1));
            *history_index = Some(i);
            *input = history[i].clone();
            CommandInputAction::Previous
        }
        KeyCode::Down => {
            if history.is_empty() {
                return CommandInputAction::Ignored;
            }
            match *history_index {
                Some(i) if i + 1 < history.len() => {
                    *history_index = Some(i + 1);
                    *input = history[i + 1].clone();
                }
                _ => {
                    *history_index = None;
                    input.clear();
                }
            }
            CommandInputAction::Next
        }
        KeyCode::Char(c) if !c.is_control() => {
            input.push(c);
            *history_index = None;
            CommandInputAction::Changed
        }
        _ => CommandInputAction::Ignored,
    }
}

/// Apply a key to the active filter and return the resulting action.
pub fn filter_key(filter: &mut String, key: KeyCode) -> FilterAction {
    match key {
        KeyCode::Esc => {
            filter.clear();
            FilterAction::Cancel
        }
        KeyCode::Enter => FilterAction::Apply,
        KeyCode::Backspace => {
            filter.pop();
            FilterAction::Changed
        }
        KeyCode::Char(c) if !c.is_control() => {
            filter.push(c);
            FilterAction::Changed
        }
        _ => FilterAction::Ignored,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Result of handling a key while editing the VM filter.
pub enum FilterAction {
    /// The filter text changed.
    Changed,
    /// Filtering was cancelled and the text cleared.
    Cancel,
    /// The current filter was submitted.
    Apply,
    /// The key did not affect filtering.
    Ignored,
}

fn refresh_interval(requested: Option<u64>) -> Duration {
    Duration::from_secs(requested.unwrap_or(DEFAULT_REFRESH_SECS).clamp(1, 60))
}

fn parse_command_words(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    for c in raw.chars() {
        if escaped {
            word.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else {
                word.push(c);
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
        } else if c.is_whitespace() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
        } else {
            word.push(c);
        }
    }
    if escaped {
        word.push('\\');
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Restores the terminal even when the loop exits early or panics.
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode().context("cannot switch the terminal to raw mode")?;
        if inside_tmux() {
            let _ = Command::new("tmux")
                .args(["set", "-p", "allow-passthrough", "on"])
                .status();
            let _ = Command::new("tmux")
                .args(["set", "-sg", "escape-time", "10"])
                .status();
        }
        execute!(stdout(), EnterAlternateScreen, Hide)
            .context("cannot enter the alternate screen")?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(stdout(), LeaveAlternateScreen);
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), Show);
    }
}

struct VmRow {
    name: String,
    state: String,
    backend: String,
    mode: String,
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
    filter: Option<String>,
    marquee: usize,
    command_input: Option<String>,
    command_history: Vec<String>,
    command_history_index: Option<usize>,
    command_output: Option<CommandResultChannel>,
    command_view: bool,
    command_result: Option<(String, Vec<String>)>,
}

type CommandResultChannel = Arc<Mutex<Option<(String, Vec<String>)>>>;

/// Run the interactive VM dashboard until the user quits.
/// Run the interactive terminal dashboard.
pub fn run(ctx: &Ctx, refresh: Option<u64>, vm: Option<String>, no_color: bool) -> Result<i32> {
    // Terminal probe: libc isatty on Unix, the std `IsTerminal` trait
    // elsewhere (the same kernel query, no unsafe, same fail-closed error).
    #[cfg(unix)]
    let interactive = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1
        && unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1;
    #[cfg(not(unix))]
    let interactive =
        io::IsTerminal::is_terminal(&io::stdin()) && io::IsTerminal::is_terminal(&stdout());
    if !interactive {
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
        filter: None,
        marquee: 0,
        command_input: None,
        command_history: Vec::new(),
        command_history_index: None,
        command_output: None,
        command_view: false,
        command_result: None,
    };
    app.refresh(ctx);
    let mut needs_draw = true;
    loop {
        let mut activity = false;
        if event::poll(Duration::from_millis(250))? {
            activity = true;
            match event::read()? {
                Event::Key(key) if app.command_input.is_some() => {
                    let mut value = app.command_input.take().unwrap_or_default();
                    match command_input_key(
                        &mut value,
                        &app.command_history,
                        &mut app.command_history_index,
                        key.code,
                    ) {
                        CommandInputAction::Cancel => {
                            app.command_history_index = None;
                        }
                        CommandInputAction::Submit => {
                            app.command_history_index = None;
                            if !value.trim().is_empty() {
                                app.start_command(value);
                            }
                        }
                        _ => app.command_input = Some(value),
                    }
                }
                Event::Key(key) if app.filter.is_some() => {
                    let mut value = app.filter.take().unwrap_or_default();
                    match filter_key(&mut value, key.code) {
                        FilterAction::Cancel => app.filter = None,
                        FilterAction::Apply => app.filter = Some(value),
                        FilterAction::Changed => app.filter = Some(value),
                        FilterAction::Ignored => app.filter = Some(value),
                    }
                }
                Event::Key(key) => match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                    KeyCode::Char('r') => app.refresh(ctx),
                    KeyCode::Char('/') => app.filter = Some(String::new()),
                    KeyCode::Char(':') => {
                        app.command_input = Some(String::new());
                        app.command_history_index = None;
                    }
                    KeyCode::Char('j') | KeyCode::Down => {
                        app.command_view = false;
                        if !app.rows.is_empty() {
                            app.selected = (app.selected + 1).min(app.rows.len() - 1);
                        }
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        app.command_view = false;
                        app.selected = app.selected.saturating_sub(1);
                    }
                    KeyCode::Enter => {
                        app.command_view = false;
                        app.log_vm = app.rows.get(app.selected).map(|row| row.name.clone());
                        app.refresh(ctx);
                    }
                    KeyCode::Char('a') => {
                        app.command_view = false;
                        app.log_vm = None;
                        app.refresh(ctx);
                    }
                    _ => {}
                },
                Event::Resize(_, _) => {}
                _ => {}
            }
        }
        if let Some(shared) = &app.command_output
            && let Ok(mut guard) = shared.lock()
            && let Some(result) = guard.take()
        {
            app.command_view = true;
            app.command_result = Some(result);
            activity = true;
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
    fn start_command(&mut self, raw: String) {
        self.filter = None;
        self.command_history.push(raw.clone());
        let args = parse_command_words(&raw);
        if args.is_empty() {
            return;
        }
        let title = format!(
            "OUT vmcrate {}",
            args.iter().take(3).cloned().collect::<Vec<_>>().join(" ")
        );
        let shared = Arc::new(Mutex::new(None));
        self.command_output = Some(shared.clone());
        self.command_result = Some((format!("running: vmcrate {}", args.join(" ")), Vec::new()));
        self.command_view = true;
        thread::spawn(move || {
            let result = Command::new(std::env::current_exe().unwrap_or_else(|_| "vmcrate".into()))
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output();
            let (label, lines) = match result {
                Ok(output) => {
                    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
                    text.push_str(&String::from_utf8_lossy(&output.stderr));
                    (title, output_tail(&text))
                }
                Err(error) => (title, vec![format!("failed to run command: {error}")]),
            };
            if let Ok(mut guard) = shared.lock() {
                *guard = Some((label, lines));
            }
        });
    }

    fn refresh(&mut self, ctx: &Ctx) {
        self.marquee = self.marquee.wrapping_add(1);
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
        let panes = pane_widths(width);
        let left_width = panes.left;
        let right_width = panes.right;
        let split = panes.divider.is_some();
        let cols = column_widths(left_width);
        let mut out = stdout();
        execute!(out, Hide, MoveTo(0, 0), Clear(ClearType::All))?;

        if backdrop_fits(height)
            && backdrop_visible(self.log_vm.is_some(), self.filter.as_deref().unwrap_or(""))
        {
            let (x, top) = backdrop_offset(width, height);
            if !self.no_color {
                execute!(out, SetForegroundColor(theme::DIM))?;
            }
            for (i, line) in BACKDROP.lines().enumerate() {
                execute!(out, MoveTo(x as u16, (top + i) as u16))?;
                write!(out, "{line}")?;
            }
            execute!(out, ResetColor)?;
        }

        execute!(out, MoveTo(0, 0), Clear(ClearType::CurrentLine))?;
        execute!(
            out,
            SetForegroundColor(theme::ACCENT),
            SetAttribute(Attribute::Bold)
        )?;
        write!(out, "vmcrate")?;
        execute!(
            out,
            SetAttribute(Attribute::Reset),
            SetForegroundColor(theme::MUTED)
        )?;
        write!(out, " {} — ", env!("CARGO_PKG_VERSION"))?;
        let hints = [
            ("q", " quit · "),
            ("r", " refresh · "),
            ("j/k", " move · "),
            ("Enter", " logs · "),
            ("a", " events · "),
            ("/", " filter"),
        ]
        .into_iter()
        .map(|(key, label)| format!("{key}{label}"))
        .collect::<String>();
        execute!(out, SetForegroundColor(theme::MUTED))?;
        let prefix_width = 9 + 3 + env!("CARGO_PKG_VERSION").chars().count();
        write!(
            out,
            "{}",
            truncate(&hints, width.saturating_sub(prefix_width))
        )?;
        let right_title = if self.command_view {
            self.command_result
                .as_ref()
                .map(|(title, _)| title.clone())
                .unwrap_or_else(|| "running command".to_string())
        } else {
            match &self.log_vm {
                Some(vm) => format!("LOGS {vm}"),
                None => "EVENTS".to_string(),
            }
        };
        execute!(out, MoveTo(0, 1), Clear(ClearType::CurrentLine))?;
        execute!(out, SetForegroundColor(theme::ACCENT))?;
        if split {
            write!(
                out,
                "{}",
                truncate("NAME / STATE / BACKEND / MODE / IP / MOUNTS", left_width)
            )?;
            execute!(out, MoveTo((left_width + 1) as u16, 1))?;
            write!(out, "{}", truncate(&right_title, right_width))?;
        } else {
            write!(
                out,
                "{}",
                truncate("NAME / STATE / BACKEND / MODE / IP / MOUNTS", width)
            )?;
        }
        execute!(out, MoveTo(0, 2), Clear(ClearType::CurrentLine))?;
        execute!(out, SetForegroundColor(theme::MUTED))?;
        write!(out, "{}", "─".repeat(separator_width(width)))?;
        execute!(out, ResetColor)?;

        let body = height.saturating_sub(4);
        let stacked_rows = body / 2;
        for index in 0..body {
            execute!(out, MoveTo(0, (index + 3) as u16))?;
            let row_index = if split || index < stacked_rows {
                Some(index)
            } else {
                None
            };
            let row = row_index.and_then(|i| self.filtered_rows().get(i).copied());
            let right_index = if split {
                Some(index)
            } else if index >= stacked_rows {
                Some(index - stacked_rows)
            } else {
                None
            };
            let right = if self.log_vm.is_some() {
                right_index
                    .and_then(|i| self.log_lines.get(i))
                    .cloned()
                    .unwrap_or_default()
            } else {
                right_index
                    .and_then(|i| self.events.get(i))
                    .cloned()
                    .unwrap_or_default()
            };
            let right = if self.command_view {
                self.command_result
                    .as_ref()
                    .and_then(|(_, lines)| lines.get(index))
                    .cloned()
                    .unwrap_or_default()
            } else {
                right
            };
            let selected = row.is_some() && row_index == Some(self.selected);
            let has_content = row.is_some() || !right.is_empty();
            if has_content {
                execute!(out, Clear(ClearType::CurrentLine))?;
            }
            if has_content {
                if let Some(row) = row {
                    let name_color = if selected { theme::ACCENT } else { theme::TEXT };
                    if !self.no_color {
                        execute!(out, SetForegroundColor(name_color))?;
                    }
                    let name = if selected {
                        sliding_window(&row.name, cols.name, self.marquee)
                    } else {
                        truncate(&row.name, cols.name)
                    };
                    write!(
                        out,
                        "{}{:<nw$}",
                        selection_prefix(selected),
                        name,
                        nw = cols.name
                    )?;
                    if !self.no_color {
                        execute!(out, SetForegroundColor(state_color(&row.state)))?;
                    }
                    write!(
                        out,
                        " {:<sw$}",
                        truncate(state_text(&row.state), cols.state),
                        sw = cols.state
                    )?;
                    if !self.no_color {
                        execute!(out, SetForegroundColor(theme::MUTED))?;
                    }
                    write!(
                        out,
                        " {:<bw$} {:<mw$} {:<iw$} {:<mw2$}",
                        truncate(&row.backend, cols.backend),
                        truncate(&row.mode, cols.mode),
                        truncate(&row.ip, cols.ip),
                        row.mounts,
                        bw = cols.backend,
                        mw = cols.mode,
                        iw = cols.ip,
                        mw2 = cols.mounts
                    )?;
                    if divider_visible(self.log_vm.is_some(), index + 3, height) {
                        execute!(out, MoveTo(left_width as u16, (index + 3) as u16))?;
                        write!(out, "│")?;
                    }
                } else if split || row_index.is_some() {
                    write!(out, "{}", " ".repeat(left_width))?;
                }
                if split {
                    execute!(out, MoveTo((left_width + 1) as u16, (index + 3) as u16))?;
                } else if row_index.is_some() {
                    write!(out, " ")?;
                }
                if let Some((timestamp, message)) = right.split_once(' ') {
                    if !self.no_color {
                        execute!(out, SetForegroundColor(theme::MUTED))?;
                    }
                    write!(out, "{timestamp} ")?;
                    if !self.no_color {
                        execute!(out, SetForegroundColor(theme::TEXT))?;
                    }
                    write!(
                        out,
                        "{}",
                        truncate(
                            message,
                            (if split { right_width } else { width })
                                .saturating_sub(timestamp.len() + 1)
                        )
                    )?;
                } else {
                    if !self.no_color {
                        execute!(out, SetForegroundColor(theme::TEXT))?;
                    }
                    write!(
                        out,
                        "{}",
                        truncate(&right, if split { right_width } else { width })
                    )?;
                }
                write!(out, "\r\n")?;
                execute!(out, ResetColor)?;
            } else {
                write!(out, "\r\n")?;
            }
            if divider_visible(self.log_vm.is_some(), index + 3, height) {
                execute!(out, MoveTo(left_width as u16, (index + 3) as u16))?;
                write!(out, "│")?;
            }
        }

        let view = self
            .log_vm
            .as_deref()
            .map(|vm| format!("logs {vm}"))
            .unwrap_or_else(|| "events".to_string());
        execute!(
            out,
            MoveTo(0, height.saturating_sub(1) as u16),
            Clear(ClearType::CurrentLine)
        )?;
        if !self.no_color {
            execute!(out, SetForegroundColor(theme::MUTED))?;
        }
        if self.command_view {
            if let Some((title, _)) = &self.command_result {
                write!(out, "{title}")?;
            }
        } else {
            write!(out, "view: {view} · {} VM(s) · refreshed ", self.rows.len())?;
        }
        if !self.no_color {
            execute!(out, SetForegroundColor(theme::TEXT))?;
        }
        write!(out, "{}", jiff::Zoned::now().strftime("%H:%M:%S"))?;
        if let Some(command) = &self.command_input {
            execute!(
                out,
                MoveTo(0, height.saturating_sub(1) as u16),
                Clear(ClearType::CurrentLine)
            )?;
            if !self.no_color {
                execute!(out, SetForegroundColor(theme::ACCENT))?;
            }
            write!(out, ":")?;
            if !self.no_color {
                execute!(out, SetForegroundColor(theme::TEXT))?;
            }
            write!(out, " {command}_")?;
            execute!(
                out,
                MoveTo(
                    (2 + command.chars().count()) as u16,
                    height.saturating_sub(1) as u16
                ),
                Show
            )?;
        } else if let Some(filter) = &self.filter {
            execute!(
                out,
                MoveTo(0, height.saturating_sub(1) as u16),
                Clear(ClearType::CurrentLine)
            )?;
            if !self.no_color {
                execute!(out, SetForegroundColor(theme::ACCENT))?;
            }
            write!(out, "filter:")?;
            if !self.no_color {
                execute!(out, SetForegroundColor(theme::TEXT))?;
            }
            write!(out, " {filter}_")?;
            execute!(
                out,
                MoveTo(
                    (8 + filter.chars().count()) as u16,
                    height.saturating_sub(1) as u16
                ),
                Show
            )?;
        } else {
            execute!(out, Hide)?;
        }
        out.flush()?;
        Ok(())
    }

    fn filtered_rows(&self) -> Vec<&VmRow> {
        let Some(filter) = self.filter.as_deref().filter(|s| !s.is_empty()) else {
            return self.rows.iter().collect();
        };
        let filter = filter.to_lowercase();
        self.rows
            .iter()
            .filter(|row| row.name.to_lowercase().contains(&filter))
            .collect()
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
            let conf = ctx.state.read_conf(&name).ok();
            let cfg = ctx.config_for_vm(&name).ok();
            let state = cfg
                .as_ref()
                .and_then(|cfg| api::vm_state_checked(cfg, &name).ok().flatten())
                .unwrap_or_else(|| "unknown".to_string());
            let backend = cfg.as_ref().map(|cfg| cfg.backend.as_conf()).unwrap_or("?");
            // M1.4: the mode comes from the persisted `MODE=` conf key; confs
            // from before M1.4 have no MODE= and read as `full`. An unreadable
            // conf degrades to `?` like the other columns.
            let mode = match (conf, cfg.as_ref()) {
                (Some(values), Some(_)) => mode_label(values.get("MODE").map(String::as_str)),
                _ => "?",
            };
            let ip = cfg
                .as_ref()
                .filter(|_| state == "running")
                .and_then(|cfg| api::vm_ip(cfg, &name))
                .unwrap_or_default();
            let mounts = ctx.state.mounts_count(&name);
            VmRow {
                name,
                state,
                backend: backend.to_string(),
                mode: mode.to_string(),
                ip,
                mounts,
            }
        })
        .collect()
}

/// The machine-mode label for one dashboard row, from the persisted `MODE=`
/// conf key (M1.4). Absent (pre-M1.4 confs) reads as `full` — every VM this
/// build could create before the micro driver was a full VM; an unknown
/// spelling degrades to `?` instead of guessing.
fn mode_label(mode: Option<&str>) -> &'static str {
    match mode.map(crate::sandboxes::VmMode::parse) {
        None => "full",
        Some(Some(kind)) => kind.as_conf(),
        Some(None) => "?",
    }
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

#[cfg(test)]
mod tests {
    use super::{mode_label, truncate};
    use crate::backends::BackendKind;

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

    /// M1.4: the mode label comes from the persisted `MODE=` conf key —
    /// absent (pre-M1.4 confs) reads as `full`, the known spellings map to
    /// their canonical form, and an unknown spelling degrades to `?`.
    #[test]
    fn mode_label_reads_the_persisted_mode_with_full_fallback() {
        assert_eq!(mode_label(None), "full");
        assert_eq!(mode_label(Some("full")), "full");
        assert_eq!(mode_label(Some("micro")), "micro");
        assert_eq!(mode_label(Some("garbage")), "?");
    }

    /// The dashboard row metadata comes from the persisted per-VM confs — no
    /// live backend needed (the state probe degrades to "unknown" for a missing
    /// binary, exactly as on screen).
    #[test]
    fn collect_rows_reads_backend_and_mode_from_the_persisted_metadata() {
        use crate::config::Config;
        use crate::ctx::Ctx;
        use crate::state::State;

        let dir =
            crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), "tui-rows");
        let state_dir = dir.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let conf = |name: &str, body: &str| {
            std::fs::write(state_dir.join(format!("{name}.conf")), body).unwrap();
        };
        conf("a-tart", "BACKEND=tart\nOS=macos\n");
        conf("b-micro-kind", "BACKEND=microvm\nOS=linux\n");
        conf("c-ovmm-conf", "BACKEND=openvmm\nOS=linux\n");
        conf("d-broken", "BACKEND=nonsense\nOS=linux\n");
        conf("e-hyphen-alias", "BACKEND=micro-vm\nOS=linux\n");
        conf("f-micro-mode", "BACKEND=micro\nMODE=micro\nOS=linux\n");
        conf("g-stale-mode", "BACKEND=tart\nMODE=garbage\nOS=macos\n");

        let cfg = Config {
            // a missing binary keeps the state probe fail-closed and cheap
            tart_bin: "/missing-vmcrate-test/tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Tart,
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: String::new(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "macos".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "4".into(),
            default_memory_mb: "4096".into(),
            default_disk_gb: "60".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 180,
            secret_patterns: vec![],
            secret_policy: crate::config::SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: state_dir.clone(),
            oauth_raw: std::collections::BTreeMap::new(),
        };
        let ctx = Ctx {
            cfg,
            state: State::new(state_dir),
        };
        let rows = super::collect_rows(&ctx);
        let row = |name: &str| rows.iter().find(|r| r.name == name).unwrap();

        let tart = row("a-tart");
        assert_eq!(tart.backend, "tart");
        assert_eq!(tart.mode, "full");
        // M1.4: a persisted MODE=micro conf shows the micro mode...
        let micro = row("f-micro-mode");
        assert_eq!(micro.backend, "micro");
        assert_eq!(micro.mode, "micro");
        // ...and an unknown MODE spelling degrades to "?" instead of guessing
        assert_eq!(row("g-stale-mode").mode, "?");
        // confs naming a backend removed with the microVM runtime (R0.4c)
        // fail closed on read — the row degrades to "?" like any unreadable
        // conf instead of advertising a runtime this build cannot drive
        for name in ["b-micro-kind", "c-ovmm-conf", "e-hyphen-alias"] {
            let stale = row(name);
            assert_eq!(stale.backend, "?", "{name}");
            assert_eq!(stale.mode, "?", "{name}");
            assert_eq!(stale.state, "unknown", "{name}");
        }
        // an unknown BACKEND conf degrades to "?" instead of guessing
        let broken = row("d-broken");
        assert_eq!(broken.backend, "?");
        assert_eq!(broken.mode, "?");
    }
}
