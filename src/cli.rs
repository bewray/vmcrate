//! CLI definition: a mirror of the sandbox.sh command surface.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "tartctl",
    version,
    about = "tartctl — manage Tart VM sandboxes for safe AI agent work"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// verify tart and generate the sandbox SSH key
    Init,
    /// clone the base image into a new VM
    Create {
        name: Option<String>,
        /// OCI image or local name (default comes from config)
        #[arg(long)]
        image: Option<String>,
        /// macos | linux (windows is reserved for a future backend)
        #[arg(long)]
        os: Option<String>,
        /// guest SSH credentials
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        pass: Option<String>,
        #[arg(long)]
        cpu: Option<String>,
        #[arg(long)]
        memory: Option<String>,
        /// new VM disk size in GB (tart can only grow a disk)
        #[arg(long)]
        disk: Option<String>,
        /// Rosetta for Linux guests (x86_64 binaries on ARM)
        #[arg(long)]
        rosetta: bool,
        /// mount PATH[:ALIAS][:ro][:sanitize], repeatable
        #[arg(long = "mount")]
        mounts: Vec<String>,
    },
    /// start the VM in the background (headless; --gui opens a window) and wait for an IP
    Up {
        name: String,
        #[arg(long)]
        gui: bool,
    },
    /// open the VM window (a headless instance is restarted)
    Gui { name: String },
    /// switch the VM back to the windowless background mode
    Headless { name: String },
    /// interactive SSH session into the VM
    Ssh { name: String },
    /// run a command in the VM over SSH
    Exec {
        name: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// install the SSH key into the guest (once, after create+up)
    Keyinstall { name: String },
    /// VM mounts (defaults to list)
    Mount {
        name: String,
        #[command(subcommand)]
        action: Option<MountAction>,
    },
    /// show the VM IP
    Ip { name: String },
    /// stop the VM
    Stop { name: String },
    /// delete the VM and its metadata
    Destroy {
        name: Option<String>,
        /// skip the confirmation prompt
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// list all sandboxes
    #[command(alias = "ls")]
    List,
    /// download a base image into the local cache
    Pull { image: Option<String> },
    /// refresh the sanitized mount copies of a VM
    Sync { name: String },
}

#[derive(Subcommand)]
pub enum MountAction {
    /// add a mount (applied on the next VM start)
    Add {
        /// host path
        host: String,
        /// mount name in the guest (defaults to the directory name)
        alias: Option<String>,
        /// read-only (a native tart option)
        #[arg(long)]
        ro: bool,
        /// knowingly bypass the secret ban
        #[arg(long)]
        force: bool,
        /// rsync a secret-free copy instead of mounting the original (the guest sees :ro)
        #[arg(long)]
        sanitize: bool,
    },
    /// show mounts
    List,
    /// remove a mount by host path
    Remove { host: String },
}
