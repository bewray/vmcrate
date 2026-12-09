//! Command implementations. Every command returns an exit code.

pub mod build;
pub mod compose;
pub mod cp;
pub mod create;
pub mod info;
pub mod init;
pub mod lifecycle;
pub mod logs;
pub mod mount;
pub mod net;
pub mod oauth;
pub mod os;
pub mod provision;
pub mod ps;
pub mod pull;
pub mod remote;
pub mod restart;
pub mod secret;
pub mod start;
pub mod sync;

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
                exact_name: false,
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
        Cmd::Start { name, gui } => start::run(ctx, &name, gui),
        Cmd::Ssh { name } => remote::ssh(ctx, &name),
        Cmd::Exec { name, command } => remote::exec(ctx, &name, command),
        Cmd::Keyinstall { name } => remote::keyinstall(ctx, &name),
        Cmd::Mount { name, action } => mount::run(ctx, &name, action),
        Cmd::Ip { name } => remote::ip_cmd(ctx, &name),
        Cmd::Stop { name } => lifecycle::stop(ctx, &name),
        Cmd::Restart {
            name,
            gui,
            headless,
        } => restart::run(ctx, &name, gui, headless),
        Cmd::Rm { name, force } => lifecycle::rm(ctx, name, force),
        Cmd::Logs { name } => logs::run(ctx, &name),
        Cmd::Info { name } => info::run(ctx, &name),
        Cmd::Cp {
            source,
            destination,
        } => cp::run(ctx, &source, &destination),
        Cmd::Ps => ps::run(ctx),
        Cmd::Pull { image } => pull::run(ctx, image),
        Cmd::Sync { name } => sync::run(ctx, &name),
        Cmd::Os { action } => os::run(ctx, action),
        Cmd::Secret { name, action } => secret::run(ctx, &name, action),
        Cmd::Oauth { name, action } => oauth::run(ctx, &name, action),
        Cmd::Provision {
            name,
            scripts,
            force,
            only,
        } => provision::run(ctx, &name, &scripts, force, only.as_deref()),
        Cmd::Net { action } => net::run(ctx, action),
        Cmd::Compose {
            file,
            env_file,
            action,
        } => compose::run(ctx, file.as_deref(), env_file.as_deref(), action),
        Cmd::Build {
            file,
            tag,
            env_file,
        } => build::run(ctx, file.as_deref(), tag.as_deref(), env_file.as_deref()),
    }
}
