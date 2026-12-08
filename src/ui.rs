//! Console output: the user plane, `[vmcrate]`-prefixed and localized via
//! `i18n`. Errors returned as `Result` are printed by main as "ERROR: ...".

/// The info() analogue: prints "[vmcrate] ...".
pub fn info(msg: impl std::fmt::Display) {
    println!("[vmcrate] {msg}");
}

/// The warn() analogue: prints "[vmcrate] WARNING: ..." to stderr.
pub fn warn(msg: impl std::fmt::Display) {
    eprintln!("[vmcrate] WARNING: {msg}");
}
