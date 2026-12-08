//! Command implementations. Every command returns an exit code (like bash).

pub mod create;
pub mod init;
pub mod lifecycle;
pub mod list;
pub mod mode;
pub mod mount;
pub mod pull;
pub mod remote;
pub mod sync;
pub mod up;

use crate::cli::Cmd;
use crate::ctx::Ctx;
use anyhow::Result;

pub fn dispatch(ctx: &Ctx, cmd: Cmd) -> Result<i32> {
    match cmd {
        Cmd::Init => init::run(ctx),
        Cmd::Create {
            name,
            image,
            os,
            user,
            pass,
            cpu,
            memory,
            disk,
            rosetta,
            mounts,
        } => create::run(
            ctx,
            create::CreateOpts {
                name,
                image,
                os,
                user,
                pass,
                cpu,
                memory,
                disk,
                rosetta,
                mounts,
            },
        ),
        Cmd::Up { name, gui } => up::run(ctx, &name, gui),
        Cmd::Gui { name } => mode::gui(ctx, &name),
        Cmd::Headless { name } => mode::headless(ctx, &name),
        Cmd::Ssh { name } => remote::ssh(ctx, &name),
        Cmd::Exec { name, command } => remote::exec(ctx, &name, command),
        Cmd::Keyinstall { name } => remote::keyinstall(ctx, &name),
        Cmd::Mount { name, action } => mount::run(ctx, &name, action),
        Cmd::Ip { name } => remote::ip_cmd(ctx, &name),
        Cmd::Stop { name } => lifecycle::stop(ctx, &name),
        Cmd::Destroy { name, force } => lifecycle::destroy(ctx, name, force),
        Cmd::List => list::run(ctx),
        Cmd::Pull { image } => pull::run(ctx, image),
        Cmd::Sync { name } => sync::run(ctx, &name),
    }
}
