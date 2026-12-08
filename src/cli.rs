//! Определение CLI: зеркало всех 15 команд sandbox.sh.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "tartctl",
    version,
    about = "tartctl — управление Tart VM-песочницами для безопасной работы ИИ"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// проверка tart + генерация SSH-ключа
    Init,
    /// клонировать базовый образ в новую VM
    Create {
        name: Option<String>,
        /// OCI-образ | локальное имя (по умолчанию из конфига)
        #[arg(long)]
        image: Option<String>,
        /// macos | linux (влияет на флаги запуска)
        #[arg(long)]
        os: Option<String>,
        /// SSH-доступ к гостю
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        pass: Option<String>,
        #[arg(long)]
        cpu: Option<String>,
        #[arg(long)]
        memory: Option<String>,
        /// маунт ПУТЬ[:АЛИЯС][:ro] — можно указывать несколько раз
        #[arg(long = "mount")]
        mounts: Vec<String>,
    },
    /// запустить VM (headless; --gui откроет окно), ждать IP
    Up {
        name: String,
        #[arg(long)]
        gui: bool,
    },
    /// открыть окно VM (если работает headless — перезапустит)
    Gui { name: String },
    /// переключить VM в фоновый режим без окна
    Headless { name: String },
    /// интерактивный SSH в VM
    Ssh { name: String },
    /// выполнить команду в VM по SSH
    Exec {
        name: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// залить SSH-ключ в гостя (после create+up)
    Keyinstall { name: String },
    /// маунты VM (по умолчанию — list)
    Mount {
        name: String,
        #[command(subcommand)]
        action: Option<MountAction>,
    },
    /// показать IP VM
    Ip { name: String },
    /// остановить VM
    Stop { name: String },
    /// удалить VM и её метаданные
    Destroy {
        name: Option<String>,
        /// без вопроса подтверждения
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// список песочниц
    #[command(alias = "ls")]
    List,
    /// скачать базовый образ в локальный кеш
    Pull { image: Option<String> },
}

#[derive(Subcommand)]
pub enum MountAction {
    /// добавить маунт (нужен рестарт VM)
    Add {
        /// хост-путь
        host: String,
        /// имя маунта в госте (по умолчанию — имя каталога)
        alias: Option<String>,
        /// только чтение (нативная опция tart)
        #[arg(long)]
        ro: bool,
        /// осознанный обход запрета секретов
        #[arg(long)]
        force: bool,
    },
    /// показать маунты
    List,
    /// убрать маунт по хост-пути
    Remove { host: String },
}
