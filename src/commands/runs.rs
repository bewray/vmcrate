//! Listing, inspecting, exporting, and managing persisted agent run records.

use crate::cli::RunsAction;
use crate::commands::run::RunRecord;
use crate::ctx::Ctx;
use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

#[derive(Serialize)]
struct RunView<'a> {
    schema_version: u32,
    phase: &'a str,
    run_id: &'a str,
    name: &'a str,
    agent: &'a str,
    agent_version: &'a str,
    provider_id: &'a str,
    workspace: &'a str,
    profile_id: &'a str,
    profile_fingerprint: &'a str,
    image_digest: &'a str,
    backend: &'a str,
    guest: &'a str,
    policy_profile_id: &'a str,
    trust_mode: &'a str,
    kit_id: &'a str,
    kit_version: u32,
    kit_hash: &'a str,
}

fn view(record: &RunRecord) -> RunView<'_> {
    let i = &record.identity;
    RunView {
        schema_version: 1,
        phase: record.phase.as_str(),
        run_id: &i.run_id,
        name: &i.name,
        agent: &i.agent,
        agent_version: &i.agent_version,
        provider_id: &i.provider_id,
        workspace: &i.workspace,
        profile_id: &i.profile_id,
        profile_fingerprint: &i.profile_fingerprint,
        image_digest: &i.image_digest,
        backend: &i.backend,
        guest: &i.guest,
        policy_profile_id: &i.policy_profile_id,
        trust_mode: &i.trust_mode,
        kit_id: &i.kit_id,
        kit_version: i.kit_version,
        kit_hash: &i.kit_hash,
    }
}

/// List, inspect, export, archive, or delete persisted agent runs.
pub fn run(ctx: &Ctx, action: RunsAction) -> Result<i32> {
    match action {
        RunsAction::List { json, all } => list(ctx, json, all),
        RunsAction::Inspect { name, json } => inspect(ctx, &name, json),
        RunsAction::Export { name, out, force } => export(ctx, &name, &out, force),
        RunsAction::Archive { name } => archive(ctx, &name),
        RunsAction::Delete { name, force } => delete(ctx, &name, force),
    }
}

fn list_records(ctx: &Ctx) -> Result<Vec<RunRecord>> {
    let root = ctx.state.dir.join("agent-runs");
    match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => bail!("agent run root is unsafe"),
        #[cfg(unix)]
        Ok(m) => {
            use std::os::unix::fs::PermissionsExt;
            if m.permissions().mode() & 0o077 != 0 {
                bail!("agent run root permissions are not private");
            }
        }
        #[cfg(not(unix))]
        Ok(_) => {}
    }
    let entries = match fs::read_dir(&root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
        Ok(entries) => entries,
    };
    let mut records = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            bail!(
                "run directory contains a symbolic link: {}",
                entry.path().display()
            );
        }
        if !file_type.is_dir() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow!("run directory name is not UTF-8"))?;
        if let Some(record) = crate::commands::run::load_run_record(&ctx.state.dir, &name)? {
            records.push(record);
        }
    }
    records.sort_by(|a, b| a.identity.name.cmp(&b.identity.name));
    Ok(records)
}

fn list(ctx: &Ctx, json: bool, all: bool) -> Result<i32> {
    let records = list_records(ctx)?
        .into_iter()
        .filter(|r| all || r.phase != crate::commands::run::RunPhase::Archived)
        .collect::<Vec<_>>();
    if json {
        let data = records.iter().map(view).collect::<Vec<_>>();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({"schema_version":1,"runs":data}))?
        );
    } else {
        println!("NAME\tPHASE\tAGENT\tWORKSPACE\tRUN ID");
        for record in records {
            println!(
                "{}\t{}\t{}\t{}\t{}",
                record.identity.name,
                record.phase.as_str(),
                record.identity.agent,
                record.identity.workspace,
                record.identity.run_id
            );
        }
    }
    Ok(0)
}

fn load(ctx: &Ctx, name: &str) -> Result<RunRecord> {
    crate::commands::run::load_run_record(&ctx.state.dir, name)?
        .ok_or_else(|| anyhow!("no persisted agent run named '{name}'"))
}

fn inspect(ctx: &Ctx, name: &str, json: bool) -> Result<i32> {
    let record = load(ctx, name)?;
    let data = serde_json::to_value(view(&record))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        let object = data.as_object().expect("RunView is an object");
        for (key, value) in object {
            println!(
                "{key}: {}",
                value
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| value.to_string())
            );
        }
    }
    Ok(0)
}

fn export(ctx: &Ctx, name: &str, out: &Path, force: bool) -> Result<i32> {
    let record = load(ctx, name)?;
    let bytes = serde_json::to_vec_pretty(&view(&record))?;
    write_export(out, &bytes, force)?;
    println!("exported redacted run record to {}", out.display());
    Ok(0)
}

fn write_export(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
                bail!("export destination is not a regular file")
            }
            Ok(_) => {
                fs::remove_file(path)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    opts.create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).with_context(|| {
        format!(
            "cannot create export file {} (use --force to replace an existing file)",
            path.display()
        )
    })?;
    file.write_all(bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn archive(ctx: &Ctx, name: &str) -> Result<i32> {
    archive_record(&ctx.state.dir, name)?;
    println!("archived run '{name}'");
    Ok(0)
}

fn archive_record(state_dir: &Path, name: &str) -> Result<()> {
    let mut record = crate::commands::run::load_run_record(state_dir, name)?
        .ok_or_else(|| anyhow!("no persisted agent run named '{name}'"))?;
    if record.phase == crate::commands::run::RunPhase::Archived {
        bail!("run '{name}' is already archived");
    }
    if !matches!(
        record.phase,
        crate::commands::run::RunPhase::Stopped | crate::commands::run::RunPhase::Failed
    ) {
        bail!("only stopped or failed runs can be archived");
    }
    record.phase = crate::commands::run::RunPhase::Archived;
    crate::commands::run::save_run_record(state_dir, &record.identity, record.phase, false)
}

fn delete(ctx: &Ctx, name: &str, force: bool) -> Result<i32> {
    let _record = load(ctx, name)?;
    if !force {
        let config_path = ctx.state.conf_file(name);
        let has_vm_config = match fs::symlink_metadata(&config_path) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        let exists_in_backend = if has_vm_config {
            false
        } else {
            crate::api::vm_exists(&ctx.cfg, name)?
        };
        if has_vm_config || exists_in_backend {
            bail!(
                "VM '{name}' still exists; stop/remove it separately or pass --force to delete only its run record"
            );
        }
    }
    delete_record(&ctx.state.dir, name)?;
    println!("deleted run record for '{name}'");
    Ok(0)
}

fn delete_record(state_dir: &Path, name: &str) -> Result<()> {
    let path = crate::commands::run::run_record_path(state_dir, name)?;
    fs::remove_file(&path).with_context(|| format!("cannot remove run record {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::run::{RunIdentity, RunPhase};

    fn record() -> RunRecord {
        RunRecord {
            phase: RunPhase::Stopped,
            identity: RunIdentity {
                run_id: "0123456789abcdef0123456789abcdef".into(),
                name: "example".into(),
                agent: "codex".into(),
                agent_version: "1".into(),
                provider_id: "provider".into(),
                provider_config_fingerprint: "fingerprint".into(),
                workspace: "/work/project".into(),
                workspace_commit: "commit".into(),
                workspace_tree: "tree".into(),
                workspace_snapshot_sha256: "snapshot".into(),
                workspace_tracked_file_count: 1,
                workspace_untracked_file_count: 0,
                workspace_ignored_file_count: 0,
                profile_manifest_path: "/profile.toml".into(),
                profile_id: "profile".into(),
                profile_fingerprint: "profile-hash".into(),
                image_digest: "sha256:image".into(),
                backend: "tart".into(),
                guest: "linux".into(),
                trust_mode: "safe".into(),
                policy_profile_id: "host-mediated-v1".into(),
                policy_hash: "policy-hash".into(),
                workspace_fingerprint: "workspace-hash".into(),
                kit_id: String::new(),
                kit_version: 0,
                kit_hash: String::new(),
                skills: Vec::new(),
            },
        }
    }

    #[test]
    fn export_is_private_and_refuses_overwrite_without_force() {
        let dir = std::env::temp_dir().join(format!("vmcrate-run-export-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("record.json");
        write_export(&out, b"{}", false).unwrap();
        assert!(write_export(&out, b"{}", false).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&out).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        write_export(&out, b"{\"safe\":true}", true).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"{\"safe\":true}\n");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn exported_view_is_redacted_and_delete_removes_only_record() {
        let data = serde_json::to_value(view(&record())).unwrap();
        let object = data.as_object().unwrap();
        for key in [
            "credential",
            "token",
            "secret",
            "provider_config_fingerprint",
        ] {
            assert!(!object.contains_key(key));
        }

        let state =
            std::env::temp_dir().join(format!("vmcrate-runs-delete-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        fs::create_dir_all(&state).unwrap();
        crate::commands::run::save_run_record(&state, &record().identity, RunPhase::Stopped, true)
            .unwrap();
        let record_path = crate::commands::run::run_record_path(&state, "example").unwrap();
        let run_dir = record_path.parent().unwrap().to_path_buf();
        delete_record(&state, "example").unwrap();
        assert!(run_dir.is_dir());
        assert!(!record_path.exists());
        fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn archive_changes_only_the_run_phase() {
        let state =
            std::env::temp_dir().join(format!("vmcrate-runs-archive-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        fs::create_dir_all(&state).unwrap();
        crate::commands::run::save_run_record(&state, &record().identity, RunPhase::Stopped, true)
            .unwrap();
        archive_record(&state, "example").unwrap();
        let archived = crate::commands::run::load_run_record(&state, "example")
            .unwrap()
            .unwrap();
        assert_eq!(archived.phase, RunPhase::Archived);
        assert_eq!(archived.identity, record().identity);
        fs::remove_dir_all(state).unwrap();
    }
}
