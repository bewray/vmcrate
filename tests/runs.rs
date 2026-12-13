//! CLI parsing tests for listing VM runs.
use clap::Parser;
use vmcrate::cli::{Cli, Cmd, RunsAction};

#[test]
fn runs_commands_parse_as_separate_top_level_commands() {
    assert!(matches!(
        Cli::try_parse_from(["vmcrate", "runs", "list", "--json", "--all"])
            .unwrap()
            .cmd,
        Cmd::Runs {
            action: RunsAction::List {
                json: true,
                all: true
            }
        }
    ));
    assert!(
        matches!(Cli::try_parse_from(["vmcrate", "runs", "inspect", "demo"]).unwrap().cmd,
        Cmd::Runs { action: RunsAction::Inspect { name, json: false } } if name == "demo")
    );
    assert!(
        matches!(Cli::try_parse_from(["vmcrate", "runs", "export", "demo", "--out", "record.json", "--force"]).unwrap().cmd,
        Cmd::Runs { action: RunsAction::Export { name, force: true, .. } } if name == "demo")
    );
    assert!(
        matches!(Cli::try_parse_from(["vmcrate", "runs", "archive", "demo"]).unwrap().cmd,
        Cmd::Runs { action: RunsAction::Archive { name } } if name == "demo")
    );
    assert!(
        matches!(Cli::try_parse_from(["vmcrate", "runs", "delete", "demo", "--force"]).unwrap().cmd,
        Cmd::Runs { action: RunsAction::Delete { name, force: true } } if name == "demo")
    );
}
