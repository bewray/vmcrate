//! CLI definition: the vmcrate command surface.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "vmcrate",
    version,
    about = "vmcrate — manage VM sandboxes for safe AI agent work"
)]
pub struct Cli {
    /// -v: debug logs on stderr, -vv: trace (the file log is always full)
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,
    /// -q: errors only on stderr
    #[arg(short = 'q', long)]
    pub quiet: bool,
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Internal owner process for an isolated agent VM.
    #[command(name = "__sandbox-runtime", hide = true)]
    SandboxRuntime {
        #[arg(long, value_name = "PATH")]
        config: std::path::PathBuf,
    },
    /// verify the selected backend and generate the sandbox SSH key
    Init {
        /// Select and persist the default driver (tart, vetu, hyperv, or micro)
        #[arg(long, value_name = "DRIVER")]
        driver: Option<String>,
        /// Deprecated alias of --driver (tart, vetu, hyperv, or micro)
        #[arg(long, value_name = "DRIVER", conflicts_with = "driver")]
        backend: Option<String>,
    },
    /// clone the base image into a new VM
    #[command(visible_alias = "new")]
    Create {
        name: String,
        /// Driver for this VM (tart, vetu, hyperv, or micro)
        #[arg(long, value_name = "DRIVER")]
        driver: Option<String>,
        /// Deprecated alias of --driver (tart, vetu, hyperv, or micro)
        #[arg(long, value_name = "DRIVER", conflicts_with = "driver")]
        backend: Option<String>,
        /// Select a named capability-aware sandbox profile
        #[arg(long, value_name = "NAME", conflicts_with_all = ["backend", "os"])]
        sandbox: Option<String>,
        /// OCI image or local name (default comes from config)
        #[arg(long, help = "Base image (default follows the selected OS and config)")]
        image: Option<String>,
        /// macos | linux (windows is reserved)
        #[arg(
            long,
            help = "Guest OS (config default_os; defaults to macos on Tart, linux on vetu)"
        )]
        os: Option<String>,
        /// Guest SSH user (default: admin)
        #[arg(long)]
        user: Option<String>,
        /// Guest SSH password (default: admin); visible in shell history and ps — prefer the default or config
        #[arg(long)]
        pass: Option<String>,
        #[arg(long, help = "vCPU count (config default_cpu; built-in default: 4)")]
        cpu: Option<String>,
        #[arg(
            long,
            help = "Memory in MiB (config default_memory_mb; built-in default: 4096)"
        )]
        memory: Option<String>,
        /// new VM disk size in GB (tart can only grow a disk)
        #[arg(
            long,
            help = "Disk size in GB (config default_disk_gb; built-in default: 60)"
        )]
        disk: Option<String>,
        /// Rosetta for Linux guests (x86_64 binaries on ARM)
        #[arg(long)]
        rosetta: bool,
        /// Prefer opening a graphics window when this VM is started
        #[arg(long)]
        gui: bool,
        /// mount PATH[:ALIAS][:ro][:force][:sanitize], repeatable
        #[arg(long = "mount")]
        mounts: Vec<String>,
    },
    /// start the VM in the background (headless; --gui opens a window) and wait for an IP (docker start)
    Start {
        name: String,
        /// Start with a graphics window
        #[arg(long, conflicts_with = "headless")]
        gui: bool,
        /// Start without a graphics window, overriding the VM preference
        #[arg(long, conflicts_with = "gui")]
        headless: bool,
    },
    /// Start an isolated Codex/OpenCode agent session in a private guest workspace
    Run {
        /// Agent runtime (codex or opencode)
        #[arg(long, conflicts_with = "kit", required_unless_present = "kit")]
        agent: Option<String>,
        /// Resolve agent and profile from a built-in versioned kit
        #[arg(long, conflicts_with_all = ["agent", "profile"])]
        kit: Option<String>,
        /// Host-side provider configuration (required for Codex)
        #[arg(long)]
        provider: Option<String>,
        /// Git repository root; staged, unstaged, and nonignored untracked files are captured
        #[arg(long, value_name = "PATH")]
        workspace: std::path::PathBuf,
        /// Unique vmcrate sandbox name
        #[arg(long)]
        name: String,
        /// Reuse an existing run only when its complete run identity matches
        #[arg(long)]
        reuse: bool,
        /// Leave the session running after setup and print its attach hint
        #[arg(long)]
        detach: bool,
        /// Pinned guest profile manifest (defaults to the bundled profile)
        #[arg(long, value_name = "PATH")]
        profile: Option<std::path::PathBuf>,
        /// Host-enforced provider route policy (JSON)
        #[arg(long, value_name = "FILE")]
        policy: Option<std::path::PathBuf>,
        /// Request trusted-direct alpha mode (currently unavailable in the host-mediated runtime)
        #[arg(long)]
        trusted: bool,
        /// Built-in skill bundle to attach (repeatable, at most 8)
        #[arg(long = "skill", value_name = "NAME", action = clap::ArgAction::Append, num_args = 1, value_parser = clap::builder::ValueParser::string())]
        skills: Vec<String>,
        /// Resolve and print the run configuration without starting a VM
        #[arg(long, conflicts_with_all = ["detach", "reuse"])]
        plan: bool,
        /// Print the resolved plan as stable JSON (requires --plan)
        #[arg(long, requires = "plan")]
        json: bool,
    },
    /// Attach to a live, vmcrate-owned agent session
    Attach { name: String },
    /// interactive SSH session into the VM
    Ssh { name: String },
    /// run a command over SSH; trailing arguments are literal (use `sh -c` for shell syntax)
    Exec {
        name: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// install the SSH key into the guest (once, after create+start)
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
    /// Run an allowlisted digest as a delegated micro VM owned by a run.
    Delegate {
        vm: String,
        #[arg(long)]
        digest: String,
        #[arg(long, required = true)]
        cmd: String,
        #[arg(long)]
        cpu: u32,
        #[arg(long)]
        memory: u32,
        #[arg(long = "idem")]
        idem: String,
    },
    /// stop a running VM and start it again (docker restart); a stopped VM is
    /// simply started, the window mode is preserved; --gui/--headless switch
    /// the display mode on the way
    Restart {
        name: String,
        /// restart with the graphics window open
        #[arg(long)]
        gui: bool,
        /// restart in the windowless background mode
        #[arg(long)]
        headless: bool,
    },
    /// remove the VM and its metadata (docker rm)
    Rm {
        name: String,
        /// skip the confirmation prompt
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// list every sandbox (docker ps)
    Ps,
    /// list sandbox profiles and their host capabilities
    Sandboxes {
        #[arg(long)]
        json: bool,
    },
    /// List or inspect built-in agent kits
    Kits {
        #[command(subcommand)]
        action: KitsAction,
    },
    /// List or inspect built-in skill bundles
    Skills {
        #[command(subcommand)]
        action: SkillsAction,
    },
    /// Inspect and manage persisted agent run sessions
    Runs {
        #[command(subcommand)]
        action: RunsAction,
    },
    /// download a base image into the local cache
    Pull { image: Option<String> },
    /// configure host-side provider credentials without sending keys to the guest
    Provider {
        #[command(subcommand)]
        action: ProviderAction,
    },
    /// Manage explicit host-mediated egress grants for an owned agent run
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// configure opt-in Docker access from a Linux guest (grants host-daemon authority)
    Docker {
        #[command(subcommand)]
        action: DockerAction,
    },
    /// tail a VM's run log (docker logs)
    Logs { name: String },
    /// open an interactive dashboard over VMs, events and logs
    Tui {
        /// refresh interval in seconds (1-60; default 3)
        #[arg(long, value_name = "SECONDS")]
        refresh: Option<u64>,
        /// start on this VM's run log
        #[arg(long, value_name = "NAME")]
        vm: Option<String>,
        /// disable reverse-video highlighting (a '>' marker is used instead)
        #[arg(long)]
        no_color: bool,
    },
    /// search the structured guest/egress event stream
    Events {
        /// only events whose subject or vm field mentions this VM
        #[arg(long)]
        vm: Option<String>,
        /// only events whose kind contains this text
        #[arg(long)]
        kind: Option<String>,
        /// case-insensitive substring search over the raw event
        #[arg(long)]
        grep: Option<String>,
        /// only events newer than this window (e.g. 15m, 2h, 1d)
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,
        /// show at most the last N matching events
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// print the raw JSONL lines
        #[arg(long)]
        json: bool,
    },
    /// show one VM's facts: os, image, state, ip, resources, mounts, secrets
    Info { name: String },
    /// perform bounded, read-only backend and operation-journal checks for one VM
    Doctor {
        /// VM name to inspect
        #[arg(long, value_name = "NAME")]
        name: String,
    },
    /// copy files between the host and the VM (docker cp syntax: vm:path)
    Cp {
        /// host path, or <vm>:<guest path> to read from the guest
        source: String,
        /// host path, or <vm>:<guest path> to write into the guest
        destination: String,
    },
    /// refresh the sanitized mount copies of a VM
    Sync { name: String },
    /// guest OS catalog (defaults to list)
    Os {
        #[command(subcommand)]
        action: Option<OsAction>,
    },
    /// VM secrets (defaults to list)
    Secret {
        name: String,
        #[command(subcommand)]
        action: Option<SecretAction>,
    },
    /// OAuth2 authorizations for a VM (tokens live on the host; the guest
    /// gets short-lived access tokens only)
    Oauth {
        name: String,
        #[command(subcommand)]
        action: Option<OauthAction>,
    },
    /// run bootstrap steps inside the guest (idempotent)
    Provision {
        name: String,
        /// script to run inside the guest, repeatable (order preserved)
        #[arg(long = "script")]
        scripts: Vec<String>,
        /// re-run even if the step already completed with the same content
        #[arg(long)]
        force: bool,
        /// run only the step matching this slug (or 1-based index)
        #[arg(long)]
        only: Option<String>,
    },
    /// guest-to-guest trust pairing (name resolution lives in compose net)
    Net {
        #[command(subcommand)]
        action: NetPairAction,
    },
    /// multi-VM projects from vmcrate-compose.yaml (docker compose conventions)
    Compose {
        /// path to the compose file (default: ./vmcrate-compose.yaml)
        #[arg(short = 'f', long)]
        file: Option<String>,
        /// .env file for ${VAR} interpolation (default: .env next to the
        /// compose file); the shell environment always wins over the file
        #[arg(long)]
        env_file: Option<String>,
        #[command(subcommand)]
        action: ComposeAction,
    },
    /// build a reusable VM image from a Sandboxfile recipe
    Build {
        /// path to the recipe (default: ./Sandboxfile.yaml)
        #[arg(short = 'f', long)]
        file: Option<String>,
        /// override the image tag from the recipe
        #[arg(long)]
        tag: Option<String>,
        /// .env file for ${VAR} interpolation of from/tag/os (default: .env
        /// next to the recipe; run: steps stay guest-side)
        #[arg(long)]
        env_file: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum KitsAction {
    /// List built-in kits
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show one built-in kit
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum RunsAction {
    /// List persisted agent runs
    List {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        all: bool,
    },
    /// Inspect one persisted agent run
    Inspect {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Export a redacted run record
    Export {
        name: String,
        #[arg(long, value_name = "FILE")]
        out: std::path::PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Archive a stopped or failed run record
    Archive { name: String },
    /// Delete only the persisted run record
    Delete {
        name: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub enum OsAction {
    /// show the catalog of guest OSes and their default images
    List,
}

#[derive(Subcommand)]
pub enum DockerAction {
    /// enable Docker access (guest processes gain host-root-equivalent authority)
    Enable { vm: String },
    /// disable Docker access for a VM
    Disable { vm: String },
}

#[derive(Subcommand)]
pub enum ProviderAction {
    /// configure a named provider (OpenAI keys are read from non-TTY stdin)
    Set {
        name: String,
        #[arg(long, value_name = "KIND", help = "openai or local")]
        kind: String,
        #[arg(long, value_name = "MODEL")]
        model: String,
        /// Port of an explicitly chosen local Responses fixture/provider
        #[arg(long, requires = "kind")]
        port: Option<u16>,
    },
    /// list provider IDs and non-secret settings
    List,
    /// remove a provider and its host-only credential
    Rm { name: String },
}

#[derive(Subcommand)]
pub enum PolicyAction {
    /// Grant one hostname and port for a bounded number of seconds
    Allow {
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: u16,
        #[arg(long, value_name = "SECONDS")]
        ttl: u64,
    },
    /// Revoke a grant by its returned ID
    Revoke {
        name: String,
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand)]
pub enum SecretAction {
    /// store a secret read from stdin (the value never goes through argv)
    Set { key: String },
    /// store a secret from a file (keys, *.pem, *.npmrc, ...)
    Setf { key: String, file: String },
    /// list secret names and sizes (never values)
    List,
    /// remove a secret from the host (and from the guest, best effort)
    Rm { key: String },
    /// deliver secrets into the guest over scp (chmod 600); all or --key NAME
    Push {
        #[arg(long)]
        key: Option<String>,
    },
    /// remove every delivered secret from the guest
    Wipe,
}

#[derive(Subcommand)]
pub enum OauthAction {
    /// authorize in the host browser (Authorization Code + PKCE, a one-shot
    /// loopback redirect); refresh tokens are stored on the host only
    Login { provider: String },
    /// stored authorizations: provider, scopes, expiry — never token values
    List,
    /// remove the stored tokens (best-effort RFC 7009 revoke first)
    Logout { provider: String },
    /// deliver a fresh short-lived access token into the guest
    /// (~/vmcrate-secrets/OAUTH_<PROVIDER>_TOKEN, chmod 600); the refresh
    /// token never leaves the host
    Push { provider: String },
    /// remove the delivered access token from the guest (and the host copy)
    Wipe { provider: String },
}

#[derive(Subcommand)]
pub enum NetPairAction {
    /// authorize a on b: a dedicated keypair is generated, b trusts it
    Pair {
        a: String,
        b: String,
        /// also copy the private key into a's guest (an informed risk)
        #[arg(long)]
        push_key: bool,
    },
    /// remove the pairing
    Unpair { a: String, b: String },
}

#[derive(Subcommand)]
pub enum ComposeAction {
    /// validate and print the effective configuration
    Config,
    /// pre-pull the images of every VM of the project
    Pull,
    /// create and start the VMs in depends_on order (IP waits run in parallel)
    Up {
        /// enable optional profiles, repeatable
        #[arg(long = "profile")]
        profiles: Vec<String>,
        /// restrict the run to these VMs (and their dependencies)
        #[arg(long = "vm")]
        vms: Vec<String>,
        /// skip the provisioning steps
        #[arg(long)]
        no_provision: bool,
        /// keep going when a VM fails
        #[arg(long)]
        keep_going: bool,
    },
    /// stop every VM of the project
    Stop,
    /// stop and start every VM of the project again (docker compose restart)
    Restart,
    /// stop and delete every VM with its metadata
    Down,
    /// run a command in one VM; trailing arguments are literal (use `sh -c` for shell syntax)
    Exec {
        vm: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// show the tail of a VM's tart run log
    Logs { vm: String },
    /// managed guest-to-guest networking for linked Tart VMs
    Net {
        #[command(subcommand)]
        action: NetAction,
    },
}

#[derive(Subcommand)]
pub enum NetAction {
    /// show the peer IP table and the hosts-sync state
    Status,
    /// re-sync the /etc/hosts blocks after a DHCP change
    Sync,
}

#[derive(Subcommand)]
pub enum MountAction {
    /// add a mount (applied on the next VM start); several paths at once via
    /// repeatable --path PATH[:ALIAS][:ro][:sanitize]
    Add {
        /// host path (legacy single form; empty when only --path is used)
        host: Option<String>,
        /// mount name in the guest for the host path (defaults to the directory name)
        alias: Option<String>,
        /// extra path in the PATH[:ALIAS][:ro][:sanitize] syntax, repeatable
        #[arg(long = "path")]
        extra_paths: Vec<String>,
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
    /// remove a mount by host path or by alias (--alias)
    Remove {
        /// host path (canonicalized as when it was added)
        host: Option<String>,
        /// remove by mount alias instead of the host path
        #[arg(long)]
        alias: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_cli_json_and_conflicts_parse() {
        assert!(Cli::try_parse_from(["vmcrate", "sandboxes", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "vmcrate",
                "create",
                "worker",
                "--sandbox",
                "tart-linux",
                "--backend",
                "tart"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "vmcrate",
                "create",
                "worker",
                "--sandbox",
                "tart-linux",
                "--os",
                "linux"
            ])
            .is_err()
        );
        // M1.4: --driver and --backend are the same axis — both given is a
        // parse-time conflict on create and init
        assert!(
            Cli::try_parse_from([
                "vmcrate",
                "create",
                "worker",
                "--driver",
                "tart",
                "--backend",
                "vetu"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["vmcrate", "init", "--driver", "tart", "--backend", "vetu"])
                .is_err()
        );
        // a consistent driver+profile pair parses; create validates the values
        assert!(
            Cli::try_parse_from([
                "vmcrate",
                "create",
                "worker",
                "--driver",
                "micro",
                "--sandbox",
                "micro-linux"
            ])
            .is_ok()
        );
    }
}

#[derive(Subcommand)]
pub enum SkillsAction {
    /// List built-in skills
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show one built-in skill
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
}
