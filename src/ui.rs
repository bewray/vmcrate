//! Консольный вывод — дословные аналоги bash-функций info/warn из sandbox.sh.
//! Префикс сообщений соответствует имени бинарника; ошибки через Result
//! печатает main в формате "ОШИБКА: ..." (аналог die).

/// Аналог `info()`: строка вида "[tartctl] ...".
pub fn info(msg: impl std::fmt::Display) {
    println!("[tartctl] {msg}");
}

/// Аналог `warn()`: строка вида "[tartctl] ВНИМАНИЕ: ..." в stderr.
pub fn warn(msg: impl std::fmt::Display) {
    eprintln!("[tartctl] ВНИМАНИЕ: {msg}");
}
