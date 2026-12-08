//! Console output — literal counterparts of the bash info/warn helpers.
//! The message prefix follows the binary name; errors returned as `Result`
//! are printed by main as "ERROR: ..." (the die analogue).

/// The info() analogue: prints "[tartctl] ...".
pub fn info(msg: impl std::fmt::Display) {
    println!("[tartctl] {msg}");
}

/// The warn() analogue: prints "[tartctl] WARNING: ..." to stderr.
pub fn warn(msg: impl std::fmt::Display) {
    eprintln!("[tartctl] WARNING: {msg}");
}
