use clap::Parser;
use vmcrate::cli::{Cli, Cmd};

#[test]
fn run_requires_named_agent_workspace_and_parses_explicit_trust_options() {
    let cli = Cli::try_parse_from([
        "vmcrate",
        "run",
        "--agent",
        "opencode",
        "--workspace",
        "/work/project",
        "--name",
        "project",
        "--provider",
        "openai-dev",
        "--reuse",
        "--detach",
        "--profile",
        "/profiles/linux.toml",
        "--trusted",
    ])
    .unwrap();
    match cli.cmd {
        Cmd::Run {
            agent,
            provider,
            workspace,
            name,
            reuse,
            detach,
            profile,
            trusted,
        } => {
            assert_eq!(agent, "opencode");
            assert_eq!(provider.as_deref(), Some("openai-dev"));
            assert_eq!(workspace, std::path::PathBuf::from("/work/project"));
            assert_eq!(name, "project");
            assert!(reuse && detach && trusted);
            assert_eq!(
                profile,
                Some(std::path::PathBuf::from("/profiles/linux.toml"))
            );
        }
        _ => panic!("expected Run command"),
    }
}

#[test]
fn run_rejects_missing_required_inputs() {
    assert!(
        Cli::try_parse_from(["vmcrate", "run", "--agent", "opencode", "--name", "project"])
            .is_err()
    );
    assert!(
        Cli::try_parse_from(["vmcrate", "run", "--workspace", ".", "--name", "project"]).is_err()
    );
}
