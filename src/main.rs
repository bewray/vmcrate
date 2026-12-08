//! tartctl — менеджер Tart VM-песочниц для безопасной работы ИИ-агентов.
//! Порт bash-версии (Infra/tart-sandbox/sandbox.sh) на Rust с полной паритетностью.

mod cli;
mod commands;
mod config;
mod ctx;
mod security;
mod ssh;
mod state;
mod tart;
mod ui;

use clap::Parser;

fn main() {
    let cmd = cli::Cli::parse().cmd;
    let ctx = match ctx::Ctx::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ОШИБКА: {e:#}");
            std::process::exit(1);
        }
    };
    match commands::dispatch(&ctx, cmd) {
        // код выхода пробрасывается как в bash (например, `up` без IP возвращает 1)
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("ОШИБКА: {e:#}");
            std::process::exit(1);
        }
    }
}
