//! `.env` files and variable interpolation for the YAML project files
//! (`vmcrate-compose.yaml`, `Sandboxfile.yaml`).
//!
//! Two related concerns live here:
//!
//! * parsing a `.env` file — a compose-compatible subset (KEY=VALUE, `#`
//!   comments, `export`, quotes). The loader is lenient on purpose: a broken
//!   line is skipped with a warning instead of failing the whole project,
//!   mirroring how docker-compose treats a dirty `.env`.
//! * interpolating `${VAR}` / `$VAR` references in host-side configuration
//!   values. The guest side never sees this layer: `run:` steps of a recipe
//!   execute inside the guest, where the guest shell owns `$` expansion —
//!   interpolating them on the host would silently corrupt existing recipes.
//!   That host-side-only scope is the same line Earthly draws between
//!   configuration data and configuration code.
//!
//! Precedence follows docker-compose: the shell environment wins over `.env`
//! values; `${VAR:-default}` fills in what neither of them provides.

use anyhow::{Context as _, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Values parsed from a `.env` file; a later duplicate key wins, like a
/// sequence of shell assignments.
pub type Vars = BTreeMap<String, String>;

/// Where interpolation looks values up: the process environment always wins,
/// the `.env` file fills in what the shell does not set (compose precedence).
#[derive(Debug, Clone, Default)]
pub struct EnvSource {
    file_vars: Vars,
}

impl EnvSource {
    /// A source backed by parsed `.env` values.
    pub fn from_vars(file_vars: Vars) -> Self {
        Self { file_vars }
    }

    /// The value of a variable: the shell first, then the `.env` file.
    /// `Some("")` means set-but-empty — the `-` vs `:-` operators care.
    pub fn lookup(&self, name: &str) -> Option<String> {
        std::env::var(name)
            .ok()
            .or_else(|| self.file_vars.get(name).cloned())
    }
}

/// Parse a `.env` file body. Invalid lines are skipped with a warning; a
/// later duplicate key overwrites the earlier one.
pub fn parse(text: &str, source: &Path, warnings: &mut Vec<String>) -> Vars {
    let mut vars = Vars::new();
    for (ln, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // `export KEY=...` — the shell-assignment prefix, not part of the name
        let line = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        let mut push_warning =
            |msg: String| warnings.push(format!("{}:{ln}: {msg}", source.display()));
        let Some((key, value)) = line.split_once('=') else {
            push_warning("not a KEY=VALUE line — skipped".to_string());
            continue;
        };
        let key = key.trim();
        if !valid_name(key) {
            push_warning(format!("invalid variable name '{key}' — line skipped"));
            continue;
        }
        let (value, issue) = unquote(value.trim());
        if let Some(issue) = issue {
            push_warning(issue);
        }
        vars.insert(key.to_string(), value);
    }
    vars
}
/// Resolve the interpolation source for a YAML project file. An explicit
/// `--env-file` path must exist (relative to the caller's CWD, like
/// docker-compose); the default `.env` sits next to the YAML file and is
/// optional — a project without one is perfectly valid.
pub fn load_env_source(
    yaml_file: &Path,
    explicit: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<EnvSource> {
    let path: PathBuf = match explicit {
        Some(p) => {
            if !p.is_file() {
                bail!("the env file {} does not exist (--env-file)", p.display());
            }
            p.to_path_buf()
        }
        None => match yaml_file.parent().map(|d| d.join(".env")) {
            Some(p) if p.is_file() => p,
            _ => return Ok(EnvSource::default()),
        },
    };
    let text = fs::read_to_string(&path)
        .with_context(|| format!("cannot read the env file {}", path.display()))?;
    Ok(EnvSource::from_vars(parse(&text, &path, warnings)))
}

/// Interpolate one scalar value; errors carry the `what` label (e.g.
/// `web: image`) so the user sees which field failed. Warnings emitted for
/// this value get the same label.
pub fn field(
    what: &str,
    raw: impl AsRef<str>,
    env: &EnvSource,
    warnings: &mut Vec<String>,
) -> Result<String> {
    let before = warnings.len();
    let out = interpolate_with(raw.as_ref(), &|name| env.lookup(name), warnings)
        .map_err(|e| anyhow::anyhow!("{what}: {e}"))?;
    for w in warnings.iter_mut().skip(before) {
        *w = format!("{what}: {w}");
    }
    Ok(out)
}

/// Interpolate one optional scalar value (a field that may be absent).
pub fn opt_field(
    what: &str,
    raw: Option<impl AsRef<str>>,
    env: &EnvSource,
    warnings: &mut Vec<String>,
) -> Result<Option<String>> {
    match raw {
        Some(r) => field(what, r, env, warnings).map(Some),
        None => Ok(None),
    }
}

/// Interpolate a list of scalars (a YAML list field); items are numbered in
/// the error labels so a broken reference points at its line.
pub fn list_field(
    what: &str,
    raw: &[impl AsRef<str>],
    env: &EnvSource,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>> {
    raw.iter()
        .enumerate()
        .map(|(i, r)| field(&format!("{what} #{}", i + 1), r, env, warnings))
        .collect()
}

/// Interpolate `$NAME`, `${NAME}`, `${NAME:-default}`, `${NAME-default}`,
/// `${NAME:?message}`, `${NAME?message}` against the `lookup` function.
/// `$$` produces a literal `$`; a `$` that starts neither form stays as-is.
/// An unset plain variable yields an empty string plus a warning — the
/// hard-error forms (`:?` / `?`) exist for values the project cannot run
/// without.
pub fn interpolate_with(
    input: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    warnings: &mut Vec<String>,
) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let Some(pos) = rest.find('$') else {
            out.push_str(rest);
            return Ok(out);
        };
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        if let Some(tail) = after.strip_prefix('$') {
            // `$$` — the escape for a literal dollar sign
            out.push('$');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix('{') {
            let end = find_closing_brace(tail)
                .ok_or_else(|| anyhow::anyhow!("unclosed '${{' in '{input}'"))?;
            let inner = &tail[..end];
            rest = &tail[end + 1..];
            expand_braced(inner, lookup, warnings, &mut out)?;
        } else {
            // bare $NAME — only a valid name is consumed, everything else
            // (like `$1` or a trailing `$`) stays literal
            let name: String = after.chars().take_while(|c| is_name_char(*c)).collect();
            if !name.is_empty() && is_name_start(name.chars().next().unwrap()) {
                rest = &after[name.len()..];
                match lookup(&name) {
                    Some(v) => out.push_str(&v),
                    None => warnings.push(format!(
                        "variable '{name}' is not set — substituting an empty string (set it in the shell environment or in .env)"
                    )),
                }
            } else {
                out.push('$');
                rest = after;
            }
        }
    }
}

/// The index of the `}` closing a `${` sequence, honouring nested `${...}`
/// inside default values (`${A:-${B}}`).
fn find_closing_brace(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (off, ch) in s.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                if depth == 0 {
                    return Some(off);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

/// Expand the inside of one `${...}`: the name, an optional operator and the
/// argument (a default value may itself contain `${...}` — recursion via
/// `interpolate_with`).
fn expand_braced(
    inner: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    warnings: &mut Vec<String>,
    out: &mut String,
) -> Result<()> {
    let name_end = inner
        .find(|c: char| !is_name_char(c))
        .unwrap_or(inner.len());
    let name = &inner[..name_end];
    if name.is_empty() || !is_name_start(name.chars().next().unwrap()) {
        bail!("invalid variable name in '${{{inner}}}'");
    }
    let tail = &inner[name_end..];
    let value = match tail.chars().next() {
        None => match lookup(name) {
            Some(v) => v,
            None => {
                warnings.push(format!(
                    "variable '{name}' is not set — substituting an empty string (set it in the shell environment or in .env)"
                ));
                String::new()
            }
        },
        // `:-` / `-`: the default applies to unset (and, with the colon, to
        // empty) values; `:?` / `?`: the same conditions turn into errors
        Some(':') => apply_colon_operator(&tail[1..], inner, name, lookup, warnings)?,
        Some('-') => match lookup(name) {
            Some(v) => v,
            None => interpolate_with(&tail[1..], lookup, warnings)?,
        },
        Some('?') => required_or_bail(name, &tail[1..], lookup(name))?,
        Some(c) => bail!("invalid character '{c}' in '${{{inner}}}'"),
    };
    out.push_str(&value);
    Ok(())
}

/// Handle the `:`-prefixed operators: `:-` (default, also for empty values)
/// and `:?` (error message, also for empty values). The `op` argument keeps
/// its operator character as the first one.
fn apply_colon_operator(
    op: &str,
    inner: &str,
    name: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    warnings: &mut Vec<String>,
) -> Result<String> {
    match op.chars().next() {
        Some('-') => match lookup(name).filter(|v| !v.is_empty()) {
            Some(v) => Ok(v),
            None => interpolate_with(&op[1..], lookup, warnings),
        },
        Some('?') => required_or_bail(name, &op[1..], lookup(name).filter(|v| !v.is_empty())),
        Some(c) => bail!("unsupported operator ':{c}' in '${{{inner}}}'"),
        None => bail!("dangling ':' in '${{{inner}}}'"),
    }
}

/// The `?` / `:?` forms: no usable value is a hard error, the operator
/// argument (if any) is the user-facing explanation.
fn required_or_bail(name: &str, message: &str, current: Option<String>) -> Result<String> {
    match current {
        Some(v) => Ok(v),
        None => {
            let why = if message.is_empty() {
                String::new()
            } else {
                format!(": {message}")
            };
            bail!("variable '{name}' is required but not set{why}")
        }
    }
}

/// A `.env` variable name: letters, digits and underscores, not starting
/// with a digit (the same set interpolation accepts in `${...}`).
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if is_name_start(c)) && chars.all(is_name_char)
}

fn is_name_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic()
}

fn is_name_char(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}

/// Strip the surrounding quotes from a value. Double quotes process escape
/// sequences, single quotes are literal (the shell reading); anything after
/// the closing quote is reported back as a warning instead of being silently
/// glued into the value. Returns `(value, optional issue text)`.
fn unquote(value: &str) -> (String, Option<String>) {
    if let Some(rest) = value.strip_prefix('"') {
        return match find_closing(rest, '"') {
            Some(end) => (
                unescape(&rest[..end]),
                describe_trailing_text(&rest[end + 1..]),
            ),
            None => (
                rest.to_string(),
                Some("unterminated double quote — the value is taken verbatim".to_string()),
            ),
        };
    }
    if let Some(rest) = value.strip_prefix('\'') {
        return match rest.find('\'') {
            Some(end) => (
                rest[..end].to_string(),
                describe_trailing_text(&rest[end + 1..]),
            ),
            None => (
                rest.to_string(),
                Some("unterminated single quote — the value is taken verbatim".to_string()),
            ),
        };
    }
    (strip_inline_comment(value).to_string(), None)
}

/// Everything after a completed quoted value.
fn describe_trailing_text(rest: &str) -> Option<String> {
    let rest = rest.trim();
    (!rest.is_empty())
        .then(|| format!("trailing characters after the closing quote — ignored: '{rest}'"))
}

/// The index of the first unescaped `quote` character.
fn find_closing(s: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (off, ch) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return Some(off);
        }
    }
    None
}

/// Process escape sequences inside a double-quoted value; unknown escapes
/// stay verbatim (a backslash plus the character).
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            // an escaped quote character loses its backslash — that is the
            // whole point of writing \" inside a double-quoted value
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            // `\\` is one literal backslash — without this arm the pair
            // would fall into the unknown-escape branch and double itself
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Cut an unquoted value at the first `#` that starts a comment: one at the
/// very beginning or preceded by whitespace. `v#tag` keeps its `#`.
fn strip_inline_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return value[..i].trim_end();
        }
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> Vars {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn interpolate(input: &str, vars: &Vars) -> Result<String> {
        let mut w = Vec::new();
        let lookup = |n: &str| vars.get(n).cloned();
        interpolate_with(input, &lookup, &mut w)
    }

    fn interpolate_warned(input: &str, vars: &Vars) -> (Result<String>, Vec<String>) {
        let mut w = Vec::new();
        let lookup = |n: &str| vars.get(n).cloned();
        (interpolate_with(input, &lookup, &mut w), w)
    }

    fn parsed(text: &str) -> (Vars, Vec<String>) {
        let mut w = Vec::new();
        let vars = parse(text, Path::new(".env"), &mut w);
        (vars, w)
    }

    #[test]
    fn parse_basics_comments_and_export() {
        let (vars, w) = parsed(
            "# a comment\n\n  # indented comment\nA=1\nexport B=two\n  export  C= three \nD=\n",
        );
        assert_eq!(vars.get("A").map(String::as_str), Some("1"));
        assert_eq!(vars.get("B").map(String::as_str), Some("two"));
        assert_eq!(vars.get("C").map(String::as_str), Some("three"));
        assert_eq!(vars.get("D").map(String::as_str), Some(""));
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn parse_quotes_single_literal_double_escapes() {
        // the payload is built from char literals so the backslashes survive
        // any layer between the source and the test (no literal `\x` runs)
        let backslash = '\\';
        let quote = '"';
        let body = format!("a{backslash}nb{backslash}tc{backslash}{backslash}d{backslash}{quote}e");
        let text = format!("LIT='x $A y'\nESC={quote}{body}{quote}\nNEG='--force'\n");
        let (vars, w) = parsed(&text);
        assert_eq!(vars.get("LIT").map(String::as_str), Some("x $A y"));
        assert_eq!(
            vars.get("ESC").map(String::as_str),
            Some(format!("a{}b{}c{}d{}e", '\n', '\t', backslash, quote).as_str())
        );
        assert_eq!(vars.get("NEG").map(String::as_str), Some("--force"));
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn parse_inline_comments_and_trailing_garbage() {
        let (vars, w) =
            parsed("A=v # note\nB=v#tag\nC=\"q # not comment\"\nD=\"ok\" junk\nE='unterminated\n");
        assert_eq!(vars.get("A").map(String::as_str), Some("v"));
        assert_eq!(vars.get("B").map(String::as_str), Some("v#tag"));
        assert_eq!(vars.get("C").map(String::as_str), Some("q # not comment"));
        assert_eq!(vars.get("D").map(String::as_str), Some("ok"));
        assert_eq!(vars.get("E").map(String::as_str), Some("unterminated"));
        assert_eq!(w.len(), 2, "{w:?}"); // trailing junk + unterminated quote
    }

    #[test]
    fn parse_invalid_lines_are_skipped_with_warnings() {
        let (vars, w) = parsed("JUST_A_WORD\n1BAD=x\n=x\nGOOD=y\n");
        assert_eq!(vars.get("GOOD").map(String::as_str), Some("y"));
        assert_eq!(vars.len(), 1);
        assert_eq!(w.len(), 3, "{w:?}");
    }

    #[test]
    fn parse_duplicate_keys_last_one_wins() {
        let (vars, _) = parsed("A=first\nA=second\n");
        assert_eq!(vars.get("A").map(String::as_str), Some("second"));
    }

    #[test]
    fn interp_plain_and_braced_forms() {
        let vars = map(&[("A", "v")]);
        assert_eq!(interpolate("$A ${A}", &vars).unwrap(), "v v");
        assert_eq!(interpolate("pre-${A}-post", &vars).unwrap(), "pre-v-post");
    }

    #[test]
    fn interp_default_operators() {
        let vars = map(&[("SET", "x"), ("EMPTY", "")]);
        // unset -> default; set-but-empty -> default (:-)
        assert_eq!(interpolate("${NOPE:-d}", &vars).unwrap(), "d");
        assert_eq!(interpolate("${EMPTY:-d}", &vars).unwrap(), "d");
        assert_eq!(interpolate("${SET:-d}", &vars).unwrap(), "x");
        // unset -> default; set-but-empty stays empty (-)
        assert_eq!(interpolate("${NOPE-d}", &vars).unwrap(), "d");
        assert_eq!(interpolate("${EMPTY-d}", &vars).unwrap(), "");
        assert_eq!(interpolate("${SET-d}", &vars).unwrap(), "x");
    }

    #[test]
    fn interp_required_forms_fail_closed() {
        let vars = map(&[("SET", "x"), ("EMPTY", "")]);
        let e = interpolate("${NOPE:?set NOPE}", &vars)
            .unwrap_err()
            .to_string();
        assert!(e.contains("NOPE") && e.contains("set NOPE"), "{e}");
        let e = interpolate("${EMPTY:?must be set}", &vars)
            .unwrap_err()
            .to_string();
        assert!(e.contains("EMPTY"), "{e}");
        let e = interpolate("${NOPE?plain}", &vars).unwrap_err().to_string();
        assert!(e.contains("NOPE") && e.contains("plain"), "{e}");
        // ? (without colon) tolerates set-but-empty
        assert_eq!(interpolate("${EMPTY?plain}", &vars).unwrap(), "");
    }

    #[test]
    fn interp_escape_and_literals() {
        let vars = map(&[("A", "v")]);
        assert_eq!(interpolate("$$HOME", &vars).unwrap(), "$HOME");
        assert_eq!(interpolate("cost: 5$", &vars).unwrap(), "cost: 5$");
        assert_eq!(interpolate("$1 arg", &vars).unwrap(), "$1 arg");
        assert_eq!(interpolate("a$b c", &vars).unwrap(), "a c"); // bare $ before space
    }

    #[test]
    fn interp_nested_defaults() {
        let vars = map(&[("B", "bee")]);
        assert_eq!(interpolate("${A:-${B}}", &vars).unwrap(), "bee");
        assert_eq!(interpolate("${B:-fallback}", &vars).unwrap(), "bee");
        let vars = map(&[("A", "aye")]);
        assert_eq!(interpolate("${A:-${B}}", &vars).unwrap(), "aye");
    }

    #[test]
    fn interp_structural_errors() {
        let vars = Vars::new();
        assert!(interpolate("${A", &vars).is_err(), "unclosed brace");
        assert!(interpolate("${}", &vars).is_err(), "empty name");
        assert!(
            interpolate("${1A}", &vars).is_err(),
            "name starts with a digit"
        );
        assert!(interpolate("${A.X}", &vars).is_err(), "invalid character");
        assert!(interpolate("${A:X}", &vars).is_err(), "unknown operator");
        assert!(interpolate("${A:}", &vars).is_err(), "dangling colon");
    }

    #[test]
    fn interp_unset_warns_and_empties() {
        let (out, w) = interpolate_warned("x-${MISSING}-y", &Vars::new());
        assert_eq!(out.unwrap(), "x--y");
        assert!(
            w.iter().any(|m| m.contains("'MISSING' is not set")),
            "{w:?}"
        );
    }

    #[test]
    fn env_source_shell_wins_over_file() {
        const OVERRIDE: &str = "VMCRATE_ENVFILE_TEST_SHELL_VALUE";
        const FALLBACK: &str = "VMCRATE_ENVFILE_TEST_FILE_VALUE";
        const MISSING: &str = "VMCRATE_ENVFILE_TEST_MISSING_VALUE";

        // Set up the actual process environment in an isolated test child,
        // independent of HOME and without racing any other in-process test.
        if std::env::var(OVERRIDE).as_deref() != Ok("from-shell") {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "envfile::tests::env_source_shell_wins_over_file"])
                .env(OVERRIDE, "from-shell")
                .env_remove(FALLBACK)
                .env_remove(MISSING)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&child.stdout);
            let stderr = String::from_utf8_lossy(&child.stderr);
            assert!(
                child.status.success() && stdout.contains("1 passed"),
                "env precedence child: {stdout} {stderr}"
            );
            return;
        }

        let src = EnvSource::from_vars(map(&[
            (OVERRIDE, "from-env-file"),
            (FALLBACK, "file-value"),
        ]));
        assert_eq!(src.lookup(OVERRIDE).as_deref(), Some("from-shell"));
        assert_eq!(src.lookup(FALLBACK).as_deref(), Some("file-value"));
        assert_eq!(src.lookup(MISSING), None, "nothing invents values");
    }

    #[test]
    fn field_helpers_label_errors() {
        let env = EnvSource::default();
        let mut w = Vec::new();
        let e = field("web: image", "${T:?set T}", &env, &mut w)
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("web: image: "), "{e}");
        let mut w = Vec::new();
        assert_eq!(
            opt_field("x: cpu", None::<String>, &env, &mut w).unwrap(),
            None
        );
        let mut w = Vec::new();
        let list = list_field("x: mounts", &["/a", "${V:-/b}"], &env, &mut w).unwrap();
        assert_eq!(list, vec!["/a".to_string(), "/b".to_string()]);
    }
}

#[cfg(test)]
mod inline_comment_tests {
    use super::*;

    #[test]
    fn hash_at_value_start_and_tail() {
        // `#` at the very start of an unquoted value is an inline comment —
        // the value is empty; this is the `i == 0` branch
        let mut w = Vec::new();
        let vars = parse("KEY=#tag\n", Path::new(".env"), &mut w);
        assert_eq!(vars.get("KEY").map(String::as_str), Some(""));
        // a trailing ` #` must not run past the end of the value: the cut
        // position is the comment start, and trim_end finishes the job
        let mut w = Vec::new();
        let vars = parse("KEY=v #\n", Path::new(".env"), &mut w);
        assert_eq!(vars.get("KEY").map(String::as_str), Some("v"));
    }
}
