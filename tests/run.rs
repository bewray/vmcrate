//! CLI parsing tests for run and workspace options.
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
            kit,
            provider,
            workspace,
            name,
            reuse,
            detach,
            profile,
            policy,
            trusted,
            skills,
            plan,
            json,
        } => {
            assert_eq!(agent.as_deref(), Some("opencode"));
            assert_eq!(kit, None);
            assert_eq!(provider.as_deref(), Some("openai-dev"));
            assert_eq!(workspace, std::path::PathBuf::from("/work/project"));
            assert_eq!(name, "project");
            assert!(reuse && detach && trusted);
            assert!(!plan && !json);
            assert!(skills.is_empty());
            assert_eq!(
                profile,
                Some(std::path::PathBuf::from("/profiles/linux.toml"))
            );
            assert_eq!(policy, None);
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

#[test]
fn kit_conflicts_with_agent_and_profile_and_requires_name() {
    let base = ["vmcrate", "run", "--workspace", "/work", "--name", "x"];
    let mut with_kit = base.to_vec();
    with_kit.extend(["--kit", "codex"]);
    let parsed = Cli::try_parse_from(with_kit).unwrap();
    assert!(matches!(parsed.cmd, Cmd::Run { agent: None, kit: Some(name), .. } if name == "codex"));
    let mut agent_conflict = base.to_vec();
    agent_conflict.extend(["--kit", "codex", "--agent", "codex"]);
    assert!(Cli::try_parse_from(agent_conflict).is_err());
    let mut profile_conflict = base.to_vec();
    profile_conflict.extend(["--kit", "codex", "--profile", "/profile"]);
    assert!(Cli::try_parse_from(profile_conflict).is_err());
}

#[test]
fn run_plan_flags_and_conflicts_parse() {
    let cli = Cli::try_parse_from([
        "vmcrate",
        "run",
        "--agent",
        "opencode",
        "--workspace",
        ".",
        "--name",
        "p",
        "--plan",
        "--json",
    ])
    .unwrap();
    assert!(matches!(
        cli.cmd,
        Cmd::Run {
            plan: true,
            json: true,
            ..
        }
    ));
    assert!(
        Cli::try_parse_from([
            "vmcrate",
            "run",
            "--agent",
            "opencode",
            "--workspace",
            ".",
            "--name",
            "p",
            "--plan",
            "--detach"
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "vmcrate",
            "run",
            "--agent",
            "opencode",
            "--workspace",
            ".",
            "--name",
            "p",
            "--plan",
            "--reuse"
        ])
        .is_err()
    );
    assert!(
        Cli::try_parse_from([
            "vmcrate",
            "run",
            "--agent",
            "opencode",
            "--workspace",
            ".",
            "--name",
            "p",
            "--json"
        ])
        .is_err()
    );
}
