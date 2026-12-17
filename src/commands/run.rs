//! Agent sandbox orchestration entry point. Preflight records pinned
//! provenance before creating a tagged VM; readiness requires guest bootstrap,
//! broker handshake, and a verified persistent agent session.

use crate::ctx::Ctx;
use crate::run_profile::{AgentRuntime, RunProfile};
use crate::sandbox_broker::{ProviderConfig, ProviderKind, ProviderSummary};
use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::ffi::CString;
use std::fs;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
/// Supported agent executables that a pinned run profile can launch.
pub enum AgentKind {
    /// OpenAI Codex CLI.
    Codex,
    /// OpenCode CLI.
    Opencode,
}

impl AgentKind {
    /// Return the profile and identity spelling used for this agent.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Opencode => "opencode",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
/// Version check used to confirm that the selected agent runtime is installed.
pub enum AgentReadyProbe {
    /// Run the Codex version probe.
    CodexVersion,
    /// Run the OpenCode version probe.
    OpencodeVersion,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
/// Validated guest command and private session identity for an agent launch.
pub struct AgentLaunchSpec {
    /// Owning run identifier; it must match the persisted run identity.
    pub run_id: String,
    /// Agent value carried by this record.
    pub agent: AgentKind,
    /// Full guest argv. `argv[0]` is always the executable pinned by profile.
    pub argv: Vec<String>,
    /// Absolute working directory inside this run's private workspace.
    pub cwd: PathBuf,
    /// Generated from run_id; callers cannot choose another session name.
    pub session_id: String,
    /// Profile-selected probe that establishes agent runtime readiness.
    pub ready_probe: AgentReadyProbe,
}

impl AgentLaunchSpec {
    /// Build a launch specification from a run identity and pinned profile.
    ///
    /// The working directory must stay inside the run's private workspace, and
    /// the profile's readiness probe must match the selected agent.
    pub fn pinned(identity: &RunIdentity, profile: &RunProfile, cwd: &Path) -> Result<Self> {
        let agent = match identity.agent.as_str() {
            "codex" => AgentKind::Codex,
            "opencode" => AgentKind::Opencode,
            _ => bail!("unsupported agent in run identity"),
        };
        let runtime = profile.agent(agent.as_str())?;
        let expected_workspace = profile.workspace_root.join(&identity.run_id);
        if !cwd.is_absolute()
            || cwd
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
            || !cwd.starts_with(&expected_workspace)
        {
            bail!("agent working directory must be an absolute private workspace path");
        }
        let session_id = format!("vmcrate-{}", identity.run_id);
        if identity.run_id.len() != 32
            || !identity.run_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            bail!("invalid run ID for agent session");
        }
        let ready_probe = match runtime.ready_probe.as_str() {
            "codex-version" if agent == AgentKind::Codex => AgentReadyProbe::CodexVersion,
            "opencode-version" if agent == AgentKind::Opencode => AgentReadyProbe::OpencodeVersion,
            _ => bail!("profile agent readiness probe does not match selected agent"),
        };
        Ok(Self {
            run_id: identity.run_id.clone(),
            agent,
            argv: vec![runtime.binary.clone()],
            cwd: cwd.to_path_buf(),
            session_id,
            ready_probe,
        })
    }
}

#[derive(Debug, Clone)]
/// Inputs used to validate, plan, and start an isolated agent run.
pub struct RunOpts {
    /// Agent value carried by this record.
    pub agent: Option<String>,
    /// Kit value carried by this record.
    pub kit: Option<String>,
    /// Provider value carried by this record.
    pub provider: Option<String>,
    /// Workspace value carried by this record.
    pub workspace: PathBuf,
    /// Name value carried by this record.
    pub name: String,
    /// Reuse value carried by this record.
    pub reuse: bool,
    /// Detach value carried by this record.
    pub detach: bool,
    /// Profile value carried by this record.
    pub profile: Option<PathBuf>,
    /// Policy value carried by this record.
    pub policy: Option<PathBuf>,
    /// Trusted value carried by this record.
    pub trusted: bool,
    /// Skills value carried by this record.
    pub skills: Vec<String>,
}

#[derive(Debug, Clone)]
/// Fully resolved run configuration after host-side validation.
pub struct RunPlan {
    /// Name value carried by this record.
    pub name: String,
    /// Profile value carried by this record.
    pub profile: RunProfile,
    /// Agent runtime value carried by this record.
    pub agent_runtime: AgentRuntime,
    /// Workspace value carried by this record.
    pub workspace: PathBuf,
    /// Workspace commit value carried by this record.
    pub workspace_commit: String,
    /// Workspace tree value carried by this record.
    pub workspace_tree: String,
    /// Trusted alpha value carried by this record.
    pub trusted_alpha: bool,
    /// Identity value carried by this record.
    pub identity: RunIdentity,
    /// Provider value carried by this record.
    pub provider: Option<ProviderSummary>,
    /// Agent policy value carried by this record.
    pub agent_policy: Option<crate::agent_policy::LoadedPolicy>,
    /// Kit value carried by this record.
    pub kit: Option<crate::agent_kit::AgentKit>,
    /// Skills value carried by this record.
    pub skills: Vec<crate::skills::Skill>,
    /// Resources value carried by this record.
    pub resources: RunResources,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// VM resource limits selected from the kit or host configuration.
pub struct RunResources {
    /// Vcpus value carried by this record.
    pub vcpus: String,
    /// Memory mib value carried by this record.
    pub memory_mib: String,
    /// Disk gb value carried by this record.
    pub disk_gb: String,
}

fn effective_resources(ctx: &Ctx, kit: Option<&crate::agent_kit::AgentKit>) -> RunResources {
    RunResources {
        vcpus: kit
            .map(|k| k.vcpus.to_string())
            .unwrap_or_else(|| ctx.cfg.default_cpu.clone()),
        memory_mib: kit
            .map(|k| k.memory_mib.to_string())
            .unwrap_or_else(|| ctx.cfg.default_memory_mb.clone()),
        disk_gb: kit
            .map(|k| k.disk_gb.to_string())
            .unwrap_or_else(|| ctx.cfg.default_disk_gb.clone()),
    }
}

fn run_create_opts(
    name: &str,
    profile: &RunProfile,
    resources: &RunResources,
) -> crate::commands::create::CreateOpts {
    crate::commands::create::CreateOpts {
        name: Some(name.to_owned()),
        backend: Some(crate::backends::BackendKind::Tart),
        sandbox: None,
        exact_name: true,
        image: Some(profile.image_reference.clone()),
        os: Some("linux".into()),
        user: Some("admin".into()),
        pass: Some(String::new()),
        cpu: Some(resources.vcpus.clone()),
        memory: Some(resources.memory_mib.clone()),
        disk: Some(resources.disk_gb.clone()),
        rosetta: false,
        gui: false,
        mounts: Vec::new(),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
/// Secret-free plan output returned by `vmcrate run --plan`.
pub struct RunPlanDocument {
    /// Schema version value carried by this record.
    pub schema_version: u32,
    /// Requested value carried by this record.
    pub requested: RequestedRun,
    /// Resolved value carried by this record.
    pub resolved: ResolvedRun,
    /// Policy value carried by this record.
    pub policy: RunPolicy,
    /// Portable value carried by this record.
    pub portable: PortableIntent,
    /// Warnings value carried by this record.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
/// Portable configuration intent; backend verification is reported separately.
pub struct PortableIntent {
    /// Schema version value carried by this record.
    pub schema_version: u32,
    /// Agent value carried by this record.
    pub agent: String,
    /// Kit value carried by this record.
    pub kit: PortableKit,
    /// Profile id value carried by this record.
    pub profile_id: String,
    /// Profile fingerprint value carried by this record.
    pub profile_fingerprint: String,
    /// Image digest value carried by this record.
    pub image_digest: String,
    /// Policy hash value carried by this record.
    pub policy_hash: String,
    /// Skills value carried by this record.
    pub skills: Vec<PlannedSkill>,
    /// Workspace fingerprint value carried by this record.
    pub workspace_fingerprint: String,
    /// Required capabilities value carried by this record.
    pub required_capabilities: Vec<String>,
    /// Backend evidence value carried by this record.
    pub backend_evidence: BackendEvidence,
}

#[derive(Debug, Clone, serde::Serialize)]
/// Optional built-in kit identity included in portable plan output.
pub struct PortableKit {
    /// Id value carried by this record.
    pub id: Option<String>,
    /// Version value carried by this record.
    pub version: Option<u32>,
    /// Hash value carried by this record.
    pub hash: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
/// Verification status and explanation for the selected backend and guest.
pub struct BackendEvidence {
    /// Backend value carried by this record.
    pub backend: String,
    /// Guest value carried by this record.
    pub guest: String,
    /// Verified value carried by this record.
    pub verified: bool,
    /// Reason value carried by this record.
    pub reason: String,
}

#[derive(Debug, Clone, serde::Serialize)]
/// User-supplied values retained in the serialized plan document.
pub struct RequestedRun {
    /// Agent value carried by this record.
    pub agent: String,
    /// Provider value carried by this record.
    pub provider: Option<String>,
    /// Workspace value carried by this record.
    pub workspace: String,
    /// Name value carried by this record.
    pub name: String,
    /// Profile value carried by this record.
    pub profile: String,
}

#[derive(Debug, Clone, serde::Serialize)]
/// Values resolved from the request, profile, kit, workspace, and provider.
pub struct ResolvedRun {
    /// Run id value carried by this record.
    pub run_id: String,
    /// Vm name value carried by this record.
    pub vm_name: String,
    /// Backend value carried by this record.
    pub backend: String,
    /// Guest value carried by this record.
    pub guest: String,
    /// Image value carried by this record.
    pub image: String,
    /// Image digest value carried by this record.
    pub image_digest: String,
    /// Vcpus value carried by this record.
    pub vcpus: String,
    /// Memory value carried by this record.
    pub memory: String,
    /// Disk value carried by this record.
    pub disk: String,
    /// Workspace value carried by this record.
    pub workspace: String,
    /// Workspace fingerprint value carried by this record.
    pub workspace_fingerprint: String,
    /// Workspace mode value carried by this record.
    pub workspace_mode: String,
    /// Mounts value carried by this record.
    pub mounts: Vec<String>,
    /// Profile id value carried by this record.
    pub profile_id: String,
    /// Profile fingerprint value carried by this record.
    pub profile_fingerprint: String,
    /// Kit id value carried by this record.
    pub kit_id: Option<String>,
    /// Kit version value carried by this record.
    pub kit_version: Option<u32>,
    /// Kit hash value carried by this record.
    pub kit_hash: Option<String>,
    /// Skills value carried by this record.
    pub skills: Vec<PlannedSkill>,
    /// Agent argv value carried by this record.
    pub agent_argv: Vec<String>,
    /// Provider value carried by this record.
    pub provider: Option<PlannedProvider>,
}

#[derive(Debug, Clone, serde::Serialize)]
/// Stable identity for a skill bundle selected for the run.
pub struct PlannedSkill {
    /// Id value carried by this record.
    pub id: String,
    /// Version value carried by this record.
    pub version: u32,
    /// Hash value carried by this record.
    pub hash: String,
}

#[derive(Debug, Clone, serde::Serialize)]
/// Public provider routing details included in a plan, without credentials.
pub struct PlannedProvider {
    /// Name value carried by this record.
    pub name: String,
    /// Kind value carried by this record.
    pub kind: String,
    /// Model value carried by this record.
    pub model: String,
    /// Route value carried by this record.
    pub route: String,
}

#[derive(Debug, Clone, serde::Serialize)]
/// Network and agent policy intent included in the plan document.
pub struct RunPolicy {
    /// Network policy id value carried by this record.
    pub network_policy_id: String,
    /// Network policy hash value carried by this record.
    pub network_policy_hash: String,
    /// Grants value carried by this record.
    pub grants: Vec<String>,
    /// Trust mode value carried by this record.
    pub trust_mode: String,
    /// Evidence value carried by this record.
    pub evidence: String,
    /// Agent policy file value carried by this record.
    pub agent_policy_file: Option<String>,
    /// Agent policy hash value carried by this record.
    pub agent_policy_hash: Option<String>,
    /// Agent policy rule count value carried by this record.
    pub agent_policy_rule_count: usize,
    /// Agent policy enforcement value carried by this record.
    pub agent_policy_enforcement: String,
}

/// Stable sandbox provenance. Temporary proxy grants and session state do not
/// belong here; the baseline security mode and policy profile do.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
/// Stable provenance used to own, identify, and safely reuse an agent run.
pub struct RunIdentity {
    /// Random 128-bit owner identifier; it is provenance, not a process lease.
    pub run_id: String,
    /// Name value carried by this record.
    pub name: String,
    /// Agent value carried by this record.
    pub agent: String,
    /// Agent version value carried by this record.
    pub agent_version: String,
    /// Provider id value carried by this record.
    pub provider_id: String,
    /// Provider config fingerprint value carried by this record.
    pub provider_config_fingerprint: String,
    /// Workspace value carried by this record.
    pub workspace: String,
    /// Workspace commit value carried by this record.
    pub workspace_commit: String,
    /// Workspace tree value carried by this record.
    pub workspace_tree: String,
    /// Workspace snapshot sha256 value carried by this record.
    pub workspace_snapshot_sha256: String,
    /// Workspace tracked file count value carried by this record.
    pub workspace_tracked_file_count: usize,
    /// Workspace untracked file count value carried by this record.
    pub workspace_untracked_file_count: usize,
    /// Workspace ignored file count value carried by this record.
    pub workspace_ignored_file_count: usize,
    /// Profile manifest path value carried by this record.
    pub profile_manifest_path: String,
    /// Profile id value carried by this record.
    pub profile_id: String,
    /// Profile fingerprint value carried by this record.
    pub profile_fingerprint: String,
    /// Image digest value carried by this record.
    pub image_digest: String,
    /// Backend value carried by this record.
    pub backend: String,
    /// Guest value carried by this record.
    pub guest: String,
    /// Trust mode value carried by this record.
    pub trust_mode: String,
    /// Policy profile id value carried by this record.
    pub policy_profile_id: String,
    #[serde(default)]
    /// Policy hash value carried by this record.
    pub policy_hash: String,
    #[serde(default)]
    /// Workspace fingerprint value carried by this record.
    pub workspace_fingerprint: String,
    #[serde(default)]
    /// Kit id value carried by this record.
    pub kit_id: String,
    #[serde(default)]
    /// Kit version value carried by this record.
    pub kit_version: u32,
    #[serde(default)]
    /// Kit hash value carried by this record.
    pub kit_hash: String,
    #[serde(default)]
    /// Skills value carried by this record.
    pub skills: Vec<crate::skills::Skill>,
}

impl RunIdentity {
    #[allow(clippy::too_many_arguments)] // one plan aggregate; splitting would scatter the identity fields
    fn from_plan(
        options: &RunOpts,
        name: &str,
        profile: &RunProfile,
        agent_runtime: &AgentRuntime,
        provider: Option<&ProviderSummary>,
        workspace: &Path,
        commit: &str,
        tree: &str,
        snapshot: &crate::workspace::WorkingTreeFingerprint,
        kit: Option<&crate::agent_kit::AgentKit>,
        skills: &[crate::skills::Skill],
    ) -> Result<Self> {
        let trusted = options.trusted;
        Ok(Self {
            run_id: String::new(),
            name: name.to_owned(),
            agent: options
                .agent
                .clone()
                .or_else(|| kit.map(|k| k.agent.clone()))
                .unwrap_or_default(),
            agent_version: agent_runtime.version.clone(),
            provider_id: options.provider.clone().unwrap_or_default(),
            provider_config_fingerprint: provider.map(provider_fingerprint).unwrap_or_default(),
            workspace: workspace.to_string_lossy().into_owned(),
            workspace_commit: commit.to_owned(),
            workspace_tree: tree.to_owned(),
            workspace_snapshot_sha256: snapshot.content_sha256.clone(),
            workspace_tracked_file_count: snapshot.tracked_file_count,
            workspace_untracked_file_count: snapshot.untracked_file_count,
            workspace_ignored_file_count: snapshot.ignored_file_count,
            profile_manifest_path: profile.manifest_path.to_string_lossy().into_owned(),
            profile_id: profile.id.clone(),
            profile_fingerprint: profile.fingerprint.clone(),
            image_digest: profile.image_digest.clone(),
            backend: "tart".into(),
            guest: "ubuntu-24.04/aarch64".into(),
            trust_mode: if trusted { "trusted-alpha" } else { "safe" }.into(),
            policy_profile_id: if trusted {
                "trusted-direct-v1".into()
            } else {
                profile.network_policy_id.clone()
            },
            policy_hash: format!(
                "sha256:{}",
                hex_digest(profile.network_policy_id.as_bytes())
            ),
            workspace_fingerprint: snapshot.content_sha256.clone(),
            kit_id: kit.map(|k| k.id.clone()).unwrap_or_default(),
            kit_version: kit.map(|k| k.version).unwrap_or_default(),
            kit_hash: kit
                .map(crate::agent_kit::canonical_hash)
                .unwrap_or_default(),
            skills: skills.to_vec(),
        })
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Build the public, secret-free plan document and print it without touching
/// state, backend, or network resources.
pub fn print_plan(ctx: &Ctx, options: RunOpts, json: bool) -> Result<i32> {
    let resolved = plan_read_only(ctx, &options)?;
    let identity = &resolved.identity;
    let provider = resolved.provider.as_ref().map(|value| PlannedProvider {
        name: value.id.clone(),
        kind: match value.kind {
            ProviderKind::OpenAi => "openai".to_owned(),
            ProviderKind::LocalResponses { .. } => "local-responses".to_owned(),
        },
        model: value.model.clone(),
        route: match value.kind {
            ProviderKind::OpenAi => "/v1/responses via host broker".to_owned(),
            ProviderKind::LocalResponses { port } => {
                format!("127.0.0.1:{port}/v1/responses via host broker")
            }
        },
    });
    let document = RunPlanDocument {
        schema_version: 1,
        requested: RequestedRun {
            agent: resolved.identity.agent.clone(),
            provider: options.provider.clone(),
            workspace: resolved.workspace.display().to_string(),
            name: options.name.clone(),
            profile: identity.profile_manifest_path.clone(),
        },
        resolved: ResolvedRun {
            run_id: identity.run_id.clone(),
            vm_name: resolved.name.clone(),
            backend: identity.backend.clone(),
            guest: identity.guest.clone(),
            image: resolved.profile.image_reference.clone(),
            image_digest: identity.image_digest.clone(),
            vcpus: resolved.resources.vcpus.clone(),
            memory: resolved.resources.memory_mib.clone(),
            disk: resolved.resources.disk_gb.clone(),
            workspace: resolved.workspace.display().to_string(),
            workspace_fingerprint: identity.workspace_fingerprint.clone(),
            workspace_mode: "private tracked and untracked snapshot".to_owned(),
            mounts: Vec::new(),
            profile_id: identity.profile_id.clone(),
            profile_fingerprint: identity.profile_fingerprint.clone(),
            kit_id: (!identity.kit_id.is_empty()).then(|| identity.kit_id.clone()),
            kit_version: (!identity.kit_id.is_empty()).then_some(identity.kit_version),
            kit_hash: (!identity.kit_hash.is_empty()).then(|| identity.kit_hash.clone()),
            skills: resolved
                .skills
                .iter()
                .map(|s| PlannedSkill {
                    id: s.id.clone(),
                    version: s.version,
                    hash: s.hash.clone(),
                })
                .collect(),
            agent_argv: vec![resolved.agent_runtime.binary.clone()],
            provider,
        },
        policy: RunPolicy {
            network_policy_id: identity.policy_profile_id.clone(),
            network_policy_hash: identity.policy_hash.clone(),
            grants: Vec::new(),
            trust_mode: identity.trust_mode.clone(),
            evidence: "unverified".to_owned(),
            agent_policy_file: resolved.agent_policy.as_ref().map(|p| p.path.clone()),
            agent_policy_hash: resolved.agent_policy.as_ref().map(|p| p.hash.clone()),
            agent_policy_rule_count: resolved
                .agent_policy
                .as_ref()
                .map_or(0, |p| p.policy.rules.len()),
            agent_policy_enforcement: if resolved.agent_policy.is_some() {
                "http provider-route rules host-enforced only; network grants unchanged".into()
            } else {
                "not supplied".into()
            },
        },
        portable: PortableIntent {
            schema_version: 1,
            agent: identity.agent.clone(),
            kit: PortableKit {
                id: (!identity.kit_id.is_empty()).then(|| identity.kit_id.clone()),
                version: (!identity.kit_id.is_empty()).then_some(identity.kit_version),
                hash: (!identity.kit_hash.is_empty()).then(|| identity.kit_hash.clone()),
            },
            profile_id: identity.profile_id.clone(),
            profile_fingerprint: identity.profile_fingerprint.clone(),
            image_digest: identity.image_digest.clone(),
            policy_hash: identity.policy_hash.clone(),
            skills: resolved
                .skills
                .iter()
                .map(|s| PlannedSkill {
                    id: s.id.clone(),
                    version: s.version,
                    hash: s.hash.clone(),
                })
                .collect(),
            workspace_fingerprint: identity.workspace_fingerprint.clone(),
            required_capabilities: resolved
                .kit
                .as_ref()
                .map(|kit| kit.required_capabilities.clone())
                .unwrap_or_default(),
            backend_evidence: BackendEvidence {
                backend: identity.backend.clone(),
                guest: identity.guest.clone(),
                verified: false,
                reason: "plan records intent only; backend and guest runtime are not verified"
                    .into(),
            },
        },
        warnings: Vec::new(),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&document)?);
    } else {
        if let Some(policy) = &resolved.agent_policy {
            println!(
                "agent policy: {} ({} rules, {}, {})",
                policy.path,
                policy.policy.rules.len(),
                policy.hash,
                document.policy.agent_policy_enforcement
            );
        }
        println!(
            "{} ({}) — {} on {} / {}",
            document.resolved.vm_name,
            document.resolved.run_id,
            document.resolved.agent_argv[0],
            document.resolved.backend,
            document.resolved.guest
        );
        println!("workspace: {}", document.resolved.workspace);
        println!(
            "skills: {}",
            document
                .resolved
                .skills
                .iter()
                .map(|s| format!("{}@v{} ({})", s.id, s.version, s.hash))
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!("image: {}", document.resolved.image_digest);
        println!(
            "portable: agent={} profile={} image={} backend={} guest={} (unverified)",
            document.portable.agent,
            document.portable.profile_id,
            document.portable.image_digest,
            document.portable.backend_evidence.backend,
            document.portable.backend_evidence.guest
        );
        println!(
            "profile: {} ({})",
            document.resolved.profile_id, document.resolved.profile_fingerprint
        );
        println!(
            "policy: {} (host-mediated, evidence: {})",
            document.policy.network_policy_id, document.policy.evidence
        );
    }
    Ok(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// RunPhase data exposed by the run interface.
pub enum RunPhase {
    /// Prepared value.
    Prepared,
    /// Creating value.
    Creating,
    /// Created value.
    Created,
    /// Bootstrapping value.
    Bootstrapping,
    /// Ready value.
    Ready,
    /// AgentRunning value.
    AgentRunning,
    /// Failed value.
    Failed,
    /// Stopped value.
    Stopped,
    /// Archived value.
    Archived,
}

impl RunPhase {
    /// Executes as str using validated run inputs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Creating => "creating",
            Self::Created => "created",
            Self::Bootstrapping => "bootstrapping",
            Self::Ready => "ready",
            Self::AgentRunning => "agent-running",
            Self::Failed => "failed",
            Self::Stopped => "stopped",
            Self::Archived => "archived",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "prepared" => Ok(Self::Prepared),
            "creating" => Ok(Self::Creating),
            "created" => Ok(Self::Created),
            "bootstrapping" => Ok(Self::Bootstrapping),
            "ready" => Ok(Self::Ready),
            "agent-running" => Ok(Self::AgentRunning),
            "failed" => Ok(Self::Failed),
            "stopped" => Ok(Self::Stopped),
            "archived" => Ok(Self::Archived),
            _ => bail!("unsupported agent run phase '{value}'"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// RunRecord data exposed by the run interface.
pub struct RunRecord {
    /// Phase value carried by this record.
    pub phase: RunPhase,
    /// Identity value carried by this record.
    pub identity: RunIdentity,
}

/// Validate all pure host/profile/workspace inputs. This function performs no
/// state writes, network access, or backend operation.
pub fn plan(ctx: &Ctx, options: &RunOpts) -> Result<RunPlan> {
    plan_inner(ctx, options, false)
}

/// Validate run inputs and resolve a plan without state writes or backend work.
///
/// Provider inspection is read-only, and reuse checks are intentionally skipped.
pub fn plan_read_only(ctx: &Ctx, options: &RunOpts) -> Result<RunPlan> {
    plan_inner(ctx, options, true)
}

fn plan_inner(ctx: &Ctx, options: &RunOpts, read_only: bool) -> Result<RunPlan> {
    // Parse and reject unsupported policy actions before any state or backend effects.
    let agent_policy = options
        .policy
        .as_deref()
        .map(crate::agent_policy::LoadedPolicy::load)
        .transpose()?;
    if let Some(policy) = &agent_policy {
        policy.require_runnable()?;
    }
    validate_skill_selection(&options.skills)?;
    let catalog = crate::skills::builtin_skills()?;
    let skills = options
        .skills
        .iter()
        .map(|id| {
            catalog
                .iter()
                .find(|s| &s.id == id)
                .cloned()
                .ok_or_else(|| anyhow!("unknown built-in skill '{id}'"))
        })
        .collect::<Result<Vec<_>>>()?;
    let kit = if let Some(name) = options.kit.as_deref() {
        Some(
            crate::agent_kit::builtin_kits()?
                .into_iter()
                .find(|k| k.id == name)
                .ok_or_else(|| anyhow!("unknown built-in agent kit '{name}'"))?,
        )
    } else {
        None
    };
    if kit.is_some() && options.agent.is_some() {
        bail!("--kit conflicts with --agent");
    }
    let agent_name = options
        .agent
        .as_deref()
        .or_else(|| kit.as_ref().map(|k| k.agent.as_str()))
        .ok_or_else(|| anyhow!("--agent is required when --kit is not supplied"))?;
    if kit.is_some() && options.profile.is_some() {
        bail!("--kit conflicts with --profile");
    }
    if !matches!(agent_name, "codex" | "opencode") {
        bail!(
            "unsupported agent '{}'; choose --agent codex or --agent opencode",
            agent_name
        );
    }
    if agent_name == "codex" && options.provider.as_deref().is_none_or(str::is_empty) {
        bail!(
            "Codex requires --provider NAME; configure a host-only provider with `vmcrate provider set NAME --kind openai --model MODEL` and send its key through stdin"
        );
    }
    if let Some(provider) = &options.provider {
        crate::security::check_vm_name(provider).context("invalid provider name")?;
    }
    let name = ctx.normalize_name(&options.name)?;
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        bail!("unsupported run host: this profile requires macOS/arm64");
    }
    if ctx.cfg.backend != crate::backends::BackendKind::Tart {
        bail!(
            "unsupported run backend '{}'; this profile requires Tart",
            ctx.cfg.backend.as_conf()
        );
    }
    let default_profile = RunProfile::default_path();
    let profile_path = options.profile.as_deref().unwrap_or(&default_profile);
    let profile = RunProfile::load(profile_path)?;
    if let Some(kit) = &kit {
        crate::agent_kit::validate(kit)?;
    }
    let agent_runtime = profile.agent(agent_name)?.clone();
    let resources = effective_resources(ctx, kit.as_ref());
    if profile.minimum_vcpus > parse_minimum(&resources.vcpus, "CPU")?
        || profile.minimum_memory_mib > parse_minimum(&resources.memory_mib, "memory")?
        || profile.minimum_disk_gb > parse_minimum(&resources.disk_gb, "disk")?
    {
        bail!("configured VM resources are below the selected run profile minimums");
    }
    if !read_only && !options.reuse {
        check_free_space(&ctx.cfg.state_dir, profile.minimum_root_free_gib)?;
    }
    crate::security::is_mount_allowed(&ctx.cfg, &options.workspace)?;
    let (workspace, workspace_commit, workspace_tree) =
        crate::workspace::validate_repository(&options.workspace, &ctx.cfg.allowed_mount_roots)?;
    let workspace_snapshot = crate::workspace::fingerprint_working_tree(
        &ctx.cfg,
        &workspace,
        &ctx.cfg.allowed_mount_roots,
    )?;
    // Workspace files are copied into a guest, so always apply the repository
    // scanner in deny mode, independent of the generic mount warn setting.
    let findings = crate::security::scan_secrets(&ctx.cfg, &workspace);
    if !findings.is_empty() {
        let relative = findings
            .iter()
            .map(|p| {
                p.strip_prefix(&workspace)
                    .unwrap_or(p)
                    .display()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "workspace contains files classified as secrets and cannot be copied to an agent guest: {relative}"
        );
    }
    if options.trusted {
        bail!(
            "trusted-direct alpha sessions are not available in the host-mediated runtime; omit --trusted to use the isolated policy"
        );
    }
    let provider = options
        .provider
        .as_deref()
        .map(|name| inspect_provider_read_only(&ctx.cfg.state_dir, name))
        .transpose()?;
    if let (Some(policy), Some(provider)) = (&agent_policy, &provider) {
        let host = match provider.kind {
            ProviderKind::OpenAi => "api.openai.com".to_owned(),
            ProviderKind::LocalResponses { .. } => "127.0.0.1".to_owned(),
        };
        if !policy.allows_http(&host, "POST", "/v1/responses") {
            bail!("agent policy denies provider route POST {host}/v1/responses");
        }
    }
    let mut identity = RunIdentity::from_plan(
        options,
        &name,
        &profile,
        &agent_runtime,
        provider.as_ref(),
        &workspace,
        &workspace_commit,
        &workspace_tree,
        &workspace_snapshot,
        kit.as_ref(),
        &skills,
    )?;
    identity.run_id = deterministic_run_id(&identity);
    if !read_only && options.reuse {
        match load_identity(&ctx.state, &name)? {
            Some((phase, existing)) if same_run_configuration(&existing, &identity) => {
                identity.run_id = existing.run_id.clone();
                if !ctx.state.conf_file(&name).is_file() {
                    bail!(
                        "run '{name}' has a prepared record but no owned VM metadata; recovery is required"
                    );
                }
                if !matches!(phase.as_str(), "ready" | "agent-running") {
                    bail!("run '{name}' is in phase '{phase}' and cannot be attached");
                }
            }
            Some((_, _)) => bail!(
                "run '{name}' exists with a different workspace, profile, backend, agent, or trust policy"
            ),
            None if ctx.state.conf_file(&name).exists() => {
                bail!("VM name '{name}' belongs to an ordinary VM, not an owned agent run")
            }
            None => bail!("no owned agent run named '{name}' exists to reuse"),
        }
    } else if !read_only
        && (ctx.state.conf_file(&name).exists() || run_dir(&ctx.state, &name).exists())
    {
        bail!(
            "VM or agent run name '{name}' already exists; choose another --name or use --reuse for a matching vmcrate run"
        );
    }
    Ok(RunPlan {
        name,
        profile,
        agent_runtime,
        workspace,
        workspace_commit,
        workspace_tree,
        trusted_alpha: true,
        identity,
        provider,
        agent_policy,
        kit,
        skills,
        resources,
    })
}

fn validate_skill_selection(ids: &[String]) -> Result<()> {
    if ids.len() > 8 {
        bail!("at most 8 --skill values may be supplied");
    }
    let mut seen = std::collections::BTreeSet::new();
    for id in ids {
        if !seen.insert(id) {
            bail!("duplicate skill id '{id}'");
        }
    }
    let catalog = crate::skills::builtin_skills()?;
    for id in ids {
        if !catalog.iter().any(|s| &s.id == id) {
            bail!("unknown built-in skill '{id}'");
        }
    }
    Ok(())
}

fn deterministic_run_id(identity: &RunIdentity) -> String {
    let stable = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        identity.name,
        identity.agent,
        identity.workspace,
        identity.workspace_fingerprint,
        identity.profile_fingerprint,
        identity.provider_config_fingerprint,
        identity.policy_hash,
        identity
            .skills
            .iter()
            .map(|s| format!("{}:{}:{}", s.id, s.version, s.hash))
            .collect::<Vec<_>>()
            .join(",")
    );
    hex_digest(stable.as_bytes())[..32].to_owned()
}

fn same_run_configuration(left: &RunIdentity, right: &RunIdentity) -> bool {
    let mut left = left.clone();
    let mut right = right.clone();
    left.run_id.clear();
    right.run_id.clear();
    left == right
}

/// Refuse persisted run operations on a host without proven private
/// state storage. In-memory planning and decoding do not grant that access.
pub fn require_private_run_storage() -> Result<()> {
    if !cfg!(unix) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "persisted agent runs are unsupported without private host state storage",
        )
        .into());
    }
    Ok(())
}

/// Persist a prepared run identity after workspace snapshot validation and
/// before VM mutation. The orchestration stage owns the later phase updates.
pub fn save_prepared_identity(state: &crate::state::State, identity: &RunIdentity) -> Result<()> {
    save_run_record(&state.dir, identity, RunPhase::Prepared, true)
}

/// Persist a run record with the requested lifecycle phase.
///
/// When `create_only` is true, an existing record is an error; records are
/// written atomically with private permissions.
pub fn save_run_record(
    state_dir: &Path,
    identity: &RunIdentity,
    phase: RunPhase,
    create_only: bool,
) -> Result<()> {
    require_private_run_storage()?;
    crate::security::check_vm_name(&identity.name)?;
    ensure_state_root(state_dir)?;
    let root = state_dir.join("agent-runs");
    ensure_private_dir(&root)?;
    let dir = root.join(&identity.name);
    ensure_private_dir(&dir)?;
    let path = dir.join("run.toml");
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("run record path is unsafe for '{}'", identity.name)
        }
        Ok(_) if create_only => {
            bail!("run record already exists for '{}'", identity.name);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
        _ => {}
    }
    crate::fsx::write_atomic(&path, &encode_run_record(identity, phase)?, 0o600)
}

/// Read and validate only a private vmcrate-owned record. Invalid or unsafe
/// records never become reusable runs.
pub fn load_identity(
    state: &crate::state::State,
    name: &str,
) -> Result<Option<(String, RunIdentity)>> {
    Ok(load_run_record(&state.dir, name)?
        .map(|record| (record.phase.as_str().to_owned(), record.identity)))
}

/// Resolve the private durable record path used by both the CLI and runtime
/// worker. This record is provenance; live process ownership still requires
/// the runtime socket handshake.
pub fn run_record_path(state_dir: &Path, name: &str) -> Result<PathBuf> {
    crate::security::check_vm_name(name)?;
    Ok(state_dir.join("agent-runs").join(name).join("run.toml"))
}

/// Load and validate a private persisted run record, if one exists.
///
/// Unsafe paths, unsupported schemas, and malformed provenance return errors.
pub fn load_run_record(state_dir: &Path, name: &str) -> Result<Option<RunRecord>> {
    require_private_run_storage()?;
    crate::security::check_vm_name(name)?;
    match fs::symlink_metadata(state_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("agent run state root is unsafe: {}", state_dir.display())
        }
        Ok(_) => {}
    }
    let root = state_dir.join("agent-runs");
    match fs::symlink_metadata(&root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("agent run root is unsafe: {}", root.display())
        }
        Ok(metadata) => check_private_mode(&metadata.permissions(), "agent run root", true)?,
    }
    let dir = root.join(name);
    match fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("run state directory is unsafe: {}", dir.display())
        }
        Ok(metadata) => check_private_mode(&metadata.permissions(), "run state directory", true)?,
    }
    let path = dir.join("run.toml");
    let metadata = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(metadata)
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || metadata.len() > 16 * 1024 =>
        {
            bail!("run record is unsafe or too large: {}", path.display())
        }
        Ok(metadata) => metadata,
    };
    check_private_mode(&metadata.permissions(), "run record", false)?;
    let source = fs::read_to_string(&path)?;
    decode_run_record(&source, name).map(Some)
}

fn encode_run_record(identity: &RunIdentity, phase: RunPhase) -> Result<String> {
    Ok(toml::to_string(&identity_document(identity, phase))?)
}

pub(crate) fn decode_run_record(source: &str, name: &str) -> Result<RunRecord> {
    crate::security::check_vm_name(name)?;
    if source.len() > 16 * 1024 {
        bail!("run record is too large");
    }
    let value: toml::Value = toml::from_str(source).context("invalid run identity record")?;
    if value.get("schema").and_then(toml::Value::as_integer) != Some(2) {
        bail!("unsupported agent run record schema");
    }
    let phase = RunPhase::parse(
        value
            .get("phase")
            .and_then(toml::Value::as_str)
            .ok_or_else(|| anyhow!("run record is missing phase"))?,
    )?;
    let identity = value
        .get("identity")
        .ok_or_else(|| anyhow!("run record is missing identity"))?;
    let text = |key: &str| -> Result<String> {
        identity
            .get(key)
            .and_then(toml::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("run identity is missing '{key}'"))
    };
    let number = |key: &str| -> Result<usize> {
        identity
            .get(key)
            .and_then(toml::Value::as_integer)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| anyhow!("run identity is missing or invalid '{key}'"))
    };
    let optional_text = |key: &str| -> String {
        identity
            .get(key)
            .and_then(toml::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let parsed = RunIdentity {
        run_id: text("run_id")?,
        name: text("name")?,
        agent: text("agent")?,
        agent_version: text("agent_version")?,
        provider_id: text("provider_id")?,
        provider_config_fingerprint: text("provider_config_fingerprint")?,
        workspace: text("workspace")?,
        workspace_commit: text("workspace_commit")?,
        workspace_tree: text("workspace_tree")?,
        workspace_snapshot_sha256: text("workspace_snapshot_sha256")?,
        workspace_tracked_file_count: number("workspace_tracked_file_count")?,
        workspace_untracked_file_count: number("workspace_untracked_file_count")?,
        workspace_ignored_file_count: number("workspace_ignored_file_count")?,
        profile_manifest_path: text("profile_manifest_path")?,
        profile_id: text("profile_id")?,
        profile_fingerprint: text("profile_fingerprint")?,
        image_digest: text("image_digest")?,
        backend: text("backend")?,
        guest: text("guest")?,
        trust_mode: text("trust_mode")?,
        policy_profile_id: text("policy_profile_id")?,
        policy_hash: optional_text("policy_hash"),
        workspace_fingerprint: optional_text("workspace_fingerprint"),
        kit_id: optional_text("kit_id"),
        kit_version: identity
            .get("kit_version")
            .and_then(toml::Value::as_integer)
            .unwrap_or_default() as u32,
        kit_hash: optional_text("kit_hash"),
        skills: identity
            .get("skills")
            .and_then(toml::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| toml::Value::try_into::<crate::skills::Skill>(v.clone()).ok())
                    .collect()
            })
            .unwrap_or_default(),
    };
    if parsed.name != name {
        bail!("run record name does not match its state path");
    }
    if parsed.run_id.len() != 32 || !parsed.run_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("run record has an invalid run identifier");
    }
    Ok(RunRecord {
        phase,
        identity: parsed,
    })
}

fn ensure_state_root(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("cannot inspect vmcrate state directory {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!(
            "vmcrate state root is not a real directory: {}",
            path.display()
        );
    }
    Ok(())
}

/// Advance an owned run through an allowed lifecycle transition.
///
/// The persisted run identifier must match `run_id`; invalid transitions fail.
pub fn transition_run_phase(
    state_dir: &Path,
    name: &str,
    run_id: &str,
    next: RunPhase,
) -> Result<RunRecord> {
    let mut record =
        load_run_record(state_dir, name)?.ok_or_else(|| anyhow!("owned run record is missing"))?;
    if record.identity.run_id != run_id {
        bail!("owned run identifier changed during lifecycle transition");
    }
    let allowed = matches!(
        (record.phase, next),
        (RunPhase::Prepared, RunPhase::Creating | RunPhase::Failed)
            | (RunPhase::Creating, RunPhase::Created | RunPhase::Failed)
            | (
                RunPhase::Created,
                RunPhase::Bootstrapping | RunPhase::Failed
            )
            | (RunPhase::Bootstrapping, RunPhase::Ready | RunPhase::Failed)
            | (
                RunPhase::Ready,
                RunPhase::AgentRunning | RunPhase::Stopped | RunPhase::Failed
            )
            | (
                RunPhase::AgentRunning,
                RunPhase::Ready | RunPhase::Stopped | RunPhase::Failed
            )
    );
    if !allowed {
        bail!(
            "invalid agent run phase transition {} -> {}",
            record.phase.as_str(),
            next.as_str()
        );
    }
    record.phase = next;
    save_run_record(state_dir, &record.identity, next, false)?;
    Ok(record)
}

fn identity_document(identity: &RunIdentity, phase: RunPhase) -> toml::Value {
    let mut fields = toml::map::Map::new();
    macro_rules! insert_str {
        ($key:literal, $value:expr) => {
            fields.insert($key.into(), toml::Value::String($value.to_owned()));
        };
    }
    insert_str!("name", identity.name);
    insert_str!("run_id", identity.run_id);
    insert_str!("agent", identity.agent);
    insert_str!("agent_version", identity.agent_version);
    insert_str!("provider_id", identity.provider_id);
    insert_str!(
        "provider_config_fingerprint",
        identity.provider_config_fingerprint
    );
    insert_str!("workspace", identity.workspace);
    insert_str!("workspace_commit", identity.workspace_commit);
    insert_str!("workspace_tree", identity.workspace_tree);
    insert_str!(
        "workspace_snapshot_sha256",
        identity.workspace_snapshot_sha256
    );
    fields.insert(
        "workspace_tracked_file_count".into(),
        (identity.workspace_tracked_file_count as i64).into(),
    );
    fields.insert(
        "workspace_untracked_file_count".into(),
        (identity.workspace_untracked_file_count as i64).into(),
    );
    fields.insert(
        "workspace_ignored_file_count".into(),
        (identity.workspace_ignored_file_count as i64).into(),
    );
    insert_str!("profile_manifest_path", identity.profile_manifest_path);
    insert_str!("profile_id", identity.profile_id);
    insert_str!("profile_fingerprint", identity.profile_fingerprint);
    insert_str!("image_digest", identity.image_digest);
    insert_str!("backend", identity.backend);
    insert_str!("guest", identity.guest);
    insert_str!("trust_mode", identity.trust_mode);
    insert_str!("policy_profile_id", identity.policy_profile_id);
    insert_str!("policy_hash", identity.policy_hash);
    insert_str!("workspace_fingerprint", identity.workspace_fingerprint);
    insert_str!("kit_id", identity.kit_id);
    fields.insert("kit_version".into(), (identity.kit_version as i64).into());
    insert_str!("kit_hash", identity.kit_hash);
    fields.insert(
        "skills".into(),
        toml::Value::try_from(&identity.skills).expect("skills serialize"),
    );
    let mut root = toml::map::Map::new();
    root.insert("schema".into(), 2.into());
    root.insert("phase".into(), phase.as_str().into());
    root.insert("identity".into(), toml::Value::Table(fields));
    toml::Value::Table(root)
}

fn runs_root(state: &crate::state::State) -> PathBuf {
    state.dir.join("agent-runs")
}

fn provider_fingerprint(provider: &ProviderSummary) -> String {
    // Identity binds only the nonsecret provider kind/model/budget. Credential
    // rotations never alter the fingerprint and key bytes are never hashed.
    let kind = match provider.kind {
        ProviderKind::OpenAi => "openai".to_owned(),
        ProviderKind::LocalResponses { port } => format!("local-responses:{port}"),
    };
    let config = ProviderConfig {
        kind: provider.kind,
        model: provider.model.clone(),
        max_output_tokens: provider.max_output_tokens,
    };
    let stable = format!("{kind}\n{}\n{}", config.model, config.max_output_tokens);
    format!("sha256:{:x}", Sha256::digest(stable.as_bytes()))
}

fn inspect_provider_read_only(state_dir: &Path, id: &str) -> Result<ProviderSummary> {
    crate::security::check_vm_name(id)?;
    let path = state_dir
        .join("broker/providers")
        .join(format!("{id}.json"));
    let metadata =
        fs::symlink_metadata(&path).with_context(|| format!("cannot inspect provider '{id}'"))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 16 * 1024 {
        bail!("provider configuration file is unsafe");
    }
    let bytes = fs::read(&path).context("cannot read provider configuration")?;
    let config: serde_json::Value =
        serde_json::from_slice(&bytes).context("invalid provider configuration")?;
    if config.get("schema").and_then(serde_json::Value::as_u64) != Some(1) {
        bail!("unsupported provider configuration schema");
    }
    let kind: ProviderKind = serde_json::from_value(
        config
            .get("kind")
            .cloned()
            .ok_or_else(|| anyhow!("provider is missing kind"))?,
    )?;
    let model = config
        .get("model")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("provider is missing model"))?
        .to_owned();
    let max_output_tokens = config
        .get("max_output_tokens")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| anyhow!("provider has invalid token limit"))?;
    let credential_path = state_dir
        .join("broker/providers")
        .join(format!("{id}.credential"));
    let credential_present = match fs::symlink_metadata(credential_path) {
        Ok(m) if m.is_file() && !m.file_type().is_symlink() => true,
        Ok(_) => bail!("provider credential file permissions or type are unsafe"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    Ok(ProviderSummary {
        id: id.to_owned(),
        kind,
        model,
        max_output_tokens,
        credential_present,
    })
}
fn run_dir(state: &crate::state::State, name: &str) -> PathBuf {
    runs_root(state).join(name)
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!("run state path is unsafe: {}", path.display())
        }
        Ok(metadata) => check_private_mode(&metadata.permissions(), "run state directory", true)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .ok_or_else(|| anyhow!("run state path has no parent"))?;
            if parent != path && !parent.exists() {
                ensure_private_dir(parent)?;
            }
            create_private_dir(path)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(_path: &Path) -> Result<()> {
    require_private_run_storage()
}

#[cfg(unix)]
fn check_private_mode(permissions: &fs::Permissions, label: &str, directory: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = permissions.mode() & 0o777;
    if mode & 0o077 != 0
        || (directory && mode & 0o700 != 0o700)
        || (!directory && mode & 0o400 == 0)
    {
        bail!("{label} must be private and owner-accessible (found mode {mode:o})");
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private_mode(
    _permissions: &fs::Permissions,
    _label: &str,
    _directory: bool,
) -> Result<()> {
    require_private_run_storage()
}

/// Create an owned isolated VM, stage its private workspace and profile, then
/// wait for the runtime to verify both broker and Codex session readiness.
pub fn run(ctx: &Ctx, options: RunOpts) -> Result<i32> {
    require_private_run_storage()?;
    let mut plan = plan(ctx, &options)?;
    if !options.reuse {
        plan.identity.run_id = random_run_id()?;
    }
    if options.reuse {
        return attach_existing(ctx, &plan.identity);
    }
    // Validate/create the private short socket root before lock, journal, run
    // record, or VM metadata writes. This catches platform path limits first.
    let control_socket = crate::sandbox_runtime::prepare_control_socket(&plan.identity.run_id)?;
    let _locks = crate::operation_lock::OperationLocks::acquire_from_env(
        &ctx.state,
        crate::operation_lock::AdmissionMode::Exclusive,
        std::slice::from_ref(&plan.name),
    )?;
    if ctx.state.conf_file(&plan.name).exists() || run_dir(&ctx.state, &plan.name).exists() {
        bail!("VM or agent run name '{}' already exists", plan.name);
    }
    let journal = crate::operation_journal::prepare(
        &ctx.state,
        crate::operation_journal::Intent::new(
            crate::operation_journal::Action::Run,
            plan.name.clone(),
            crate::backends::BackendKind::Tart,
        ),
    )?;
    let started = start_new_run(ctx, &plan, &options, &control_socket);
    match started {
        Ok((runtime, spec)) => {
            journal.finish(Some(0))?;
            drop(_locks);
            if options.detach {
                println!(
                    "agent session is running; attach with `vmcrate attach {}`",
                    plan.name
                );
                drop(runtime);
                Ok(0)
            } else {
                crate::sandbox_session::attach(&runtime, &spec)
            }
        }
        Err(error) => {
            if let Ok(Some(record)) = load_run_record(&ctx.state.dir, &plan.name)
                && !matches!(record.phase, RunPhase::Failed | RunPhase::Stopped)
            {
                let _ = transition_run_phase(
                    &ctx.state.dir,
                    &plan.name,
                    &record.identity.run_id,
                    RunPhase::Failed,
                );
            }
            journal.finish(None)?;
            Err(error)
        }
    }
}

fn random_run_id() -> Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn start_new_run(
    ctx: &Ctx,
    plan: &RunPlan,
    _options: &RunOpts,
    control_socket: &Path,
) -> Result<(crate::sandbox_runtime::RuntimeClient, AgentLaunchSpec)> {
    let run_root = run_dir(&ctx.state, &plan.name);
    ensure_private_dir(&run_root)?;
    let snapshot = crate::workspace::create_working_snapshot(
        &ctx.cfg,
        &plan.workspace,
        &run_root.join("workspace-snapshot"),
        &ctx.cfg.allowed_mount_roots,
    )?;
    if snapshot.content_sha256 != plan.identity.workspace_snapshot_sha256
        || snapshot.commit != plan.identity.workspace_commit
        || snapshot.tree != plan.identity.workspace_tree
    {
        bail!("workspace changed after preflight; no VM was created");
    }
    save_prepared_identity(&ctx.state, &plan.identity)?;
    transition_run_phase(
        &ctx.state.dir,
        &plan.name,
        &plan.identity.run_id,
        RunPhase::Creating,
    )?;

    let artifact_bundle = run_root.join("profile-bundle.tar.gz");
    build_profile_bundle(&plan.profile.profile_dir, &artifact_bundle)?;
    let workspace_archive = run_root.join("workspace.tar.gz");
    build_workspace_archive(&snapshot.path, &workspace_archive)?;

    crate::commands::create::run(
        ctx,
        run_create_opts(&plan.name, &plan.profile, &plan.resources),
    )?;
    let mut vm_conf = ctx.state.read_conf(&plan.name)?;
    vm_conf.remove("SSH_PASSWORD");
    vm_conf.insert("RUN_ID".into(), plan.identity.run_id.clone());
    vm_conf.insert(
        "RUN_NETWORK_POLICY".into(),
        plan.identity.policy_profile_id.clone(),
    );
    ctx.state.write_conf(&plan.name, &vm_conf)?;
    transition_run_phase(
        &ctx.state.dir,
        &plan.name,
        &plan.identity.run_id,
        RunPhase::Created,
    )?;
    transition_run_phase(
        &ctx.state.dir,
        &plan.name,
        &plan.identity.run_id,
        RunPhase::Bootstrapping,
    )?;

    let runtime_dir = run_root.join("runtime");
    ensure_private_dir(&runtime_dir)?;
    let runtime_config = crate::sandbox_runtime::RuntimeConfig {
        schema: 1,
        run_id: plan.identity.run_id.clone(),
        vm_name: plan.name.clone(),
        profile_fingerprint: plan.profile.fingerprint.clone(),
        state_dir: ctx.state.dir.clone(),
        run_record_path: run_record_path(&ctx.state.dir, &plan.name)?,
        profile_manifest_path: plan.profile.manifest_path.clone(),
        tart_bin: PathBuf::from(&ctx.cfg.tart_bin),
        home: std::env::var_os("HOME").map(PathBuf::from),
        runtime_dir: runtime_dir.clone(),
        control_socket: control_socket.to_path_buf(),
        network_policy_file: run_root.join("network-policy.json"),
        provider_id: Some(
            plan.provider
                .as_ref()
                .ok_or_else(|| anyhow!("Codex provider is missing"))?
                .id
                .clone(),
        ),
        guest_bridge_path: PathBuf::from("/usr/local/lib/vmcrate/bridge.py"),
        guest_port: 37641,
        // C3 run budget; the runtime worker mints the run token with this TTL
        // and enforces it against the control-loop lifetime.
        wall_clock_timeout_secs: crate::sandbox_runtime::DEFAULT_WALL_CLOCK_TIMEOUT_SECS,
    };
    let runtime_path = runtime_config_path(&ctx.state.dir, &plan.name);
    crate::fsx::write_atomic(
        &runtime_path,
        &serde_json::to_string(&runtime_config)?,
        0o600,
    )?;
    let mut runtime = crate::sandbox_runtime::spawn_runtime(&runtime_path)?;
    let startup = (|| -> Result<AgentLaunchSpec> {
        let transport = crate::guest_transport::TartGuestTransport::new(
            PathBuf::from(&ctx.cfg.tart_bin),
            plan.name.clone(),
        )?;
        install_guest_directory(&transport, "/usr/local/lib/vmcrate")?;
        stream_archive(&transport, &artifact_bundle, "/usr/local/lib/vmcrate")?;
        let guest_workspace = plan.profile.workspace_root.join(&plan.identity.run_id);
        install_guest_directory(
            &transport,
            guest_workspace
                .to_str()
                .ok_or_else(|| anyhow!("guest workspace path is not UTF-8"))?,
        )?;
        stream_archive(
            &transport,
            &workspace_archive,
            guest_workspace
                .to_str()
                .ok_or_else(|| anyhow!("guest workspace path is not UTF-8"))?,
        )?;
        let guest_workspace = guest_workspace
            .to_str()
            .ok_or_else(|| anyhow!("guest workspace path is not UTF-8"))?;
        guest_exec_ok(
            &transport,
            &["sudo", "-n", "chown", "-R", "admin:admin", guest_workspace],
            "set guest workspace ownership",
        )?;
        init_guest_repository(&transport, guest_workspace)?;
        for skill in &plan.skills {
            let stage = run_root.join(format!("skill-{}.tar.gz", skill.id));
            build_workspace_archive(&skill.directory, &stage)?;
            let guest_skills = format!("/home/admin/.vmcrate/skills/{}", skill.id);
            guest_exec_ok(
                &transport,
                &[
                    "sudo",
                    "-n",
                    "install",
                    "-d",
                    "-m",
                    "0700",
                    "-o",
                    "admin",
                    "-g",
                    "admin",
                    &guest_skills,
                ],
                "create private guest skill directory",
            )?;
            stream_archive(&transport, &stage, &guest_skills)
                .context(format!("transfer built-in skill '{}'", skill.id))?;
            guest_exec_ok(
                &transport,
                &["sudo", "-n", "chown", "-R", "admin:admin", &guest_skills],
                "set guest skill ownership",
            )?;
            guest_exec_ok(
                &transport,
                &["sudo", "-n", "chmod", "-R", "u=rwX,go=", &guest_skills],
                "set private guest skill permissions",
            )?;
        }
        guest_exec_ok(
            &transport,
            &[
                "sudo",
                "-n",
                "bash",
                "/usr/local/lib/vmcrate/bootstrap.sh",
                "--agent",
                &plan.identity.agent,
            ],
            "bootstrap pinned agent profile",
        )?;
        let ready = guest_exec(
            &transport,
            &[
                "sudo",
                "-n",
                "/usr/local/lib/vmcrate/ready-probe.sh",
                "--agent",
                &plan.identity.agent,
            ],
        )?;
        ensure_guest_success(ready, "run profile readiness probe")?;
        guest_exec_ok(
            &transport,
            &["sudo", "-n", "passwd", "-l", "admin"],
            "disable the base image password login",
        )?;
        let spec =
            AgentLaunchSpec::pinned(&plan.identity, &plan.profile, Path::new(guest_workspace))?;
        let status = runtime.activate(spec.clone())?;
        if !status.ready() {
            bail!("sandbox runtime did not confirm the broker and agent session as ready");
        }
        Ok(spec)
    })();
    match startup {
        Ok(spec) => Ok((runtime, spec)),
        Err(error) => {
            if let Err(cleanup) = runtime.shutdown() {
                return Err(error.context(format!("runtime cleanup also failed: {cleanup:#}")));
            }
            Err(error)
        }
    }
}

fn init_guest_repository(
    transport: &crate::guest_transport::TartGuestTransport,
    path: &str,
) -> Result<()> {
    let prefix = [
        "sudo",
        "-n",
        "-u",
        "admin",
        "--",
        "env",
        "GIT_CONFIG_NOSYSTEM=1",
        "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0",
        "GIT_ATTR_NOSYSTEM=1",
        "GIT_OPTIONAL_LOCKS=0",
    ];
    let mut init = prefix.to_vec();
    init.extend([
        "git",
        "-C",
        path,
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "init",
    ]);
    guest_exec_ok(
        transport,
        &init,
        "initialize the guest-private Git repository",
    )?;
    let mut add = prefix.to_vec();
    add.extend([
        "git",
        "-C",
        path,
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "add",
        "--all",
    ]);
    guest_exec_ok(transport, &add, "stage the private workspace baseline")?;
    let mut commit = prefix.to_vec();
    commit.extend([
        "git",
        "-C",
        path,
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "user.name=vmcrate sandbox",
        "-c",
        "user.email=vmcrate@localhost",
        "commit",
        "--allow-empty",
        "-m",
        "vmcrate private workspace baseline",
    ]);
    guest_exec_ok(transport, &commit, "create the guest-private Git baseline")
}

fn build_profile_bundle(profile_dir: &Path, destination: &Path) -> Result<()> {
    use std::process::{Command, Stdio};
    let file = private_output_file(destination)?;
    let home = std::env::var_os("HOME").unwrap_or_default();
    let status = Command::new(profile_dir.join("prepare-artifacts.sh"))
        .arg("--bundle")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
        .env("HOME", home)
        .envs(
            std::env::var_os("VMCRATE_AGENT_CACHE_DIR")
                .map(|path| ("VMCRATE_AGENT_CACHE_DIR", path)),
        )
        .stdout(Stdio::from(file))
        .stderr(Stdio::inherit())
        .status()
        .context("cannot prepare checksummed profile artifacts")?;
    if !status.success() {
        bail!("profile artifact preparation failed ({status})");
    }
    let size = fs::metadata(destination)?.len();
    if size == 0 || size > crate::guest_transport::BULK_TRANSFER_LIMITS.max_total_bytes as u64 {
        bail!("verified profile bundle is empty or exceeds the 512 MiB transfer limit");
    }
    Ok(())
}

fn build_workspace_archive(workspace: &Path, destination: &Path) -> Result<()> {
    use std::process::{Command, Stdio};
    let file = private_output_file(destination)?;
    let status = Command::new("tar")
        .args(["-czf", "-"])
        .arg("-C")
        .arg(workspace)
        .arg(".")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin")
        .stdout(Stdio::from(file))
        .stderr(Stdio::inherit())
        .status()
        .context("cannot create private workspace transfer archive")?;
    if !status.success() {
        bail!("workspace archive creation failed ({status})");
    }
    let size = fs::metadata(destination)?.len();
    if size == 0 || size > crate::guest_transport::BULK_TRANSFER_LIMITS.max_total_bytes as u64 {
        bail!("workspace archive is empty or exceeds the 512 MiB transfer limit");
    }
    Ok(())
}

fn private_output_file(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn install_guest_directory(
    transport: &crate::guest_transport::TartGuestTransport,
    path: &str,
) -> Result<()> {
    let output = guest_exec(
        transport,
        &["sudo", "-n", "install", "-d", "-m", "0755", path],
    )?;
    ensure_guest_success(output, "create guest staging directory")
}

fn stream_archive(
    transport: &crate::guest_transport::TartGuestTransport,
    archive: &Path,
    guest_directory: &str,
) -> Result<()> {
    use crate::guest_transport::GuestStreamFactory;
    use std::io::Read;
    use std::time::{Duration, Instant};
    let argv = ["sudo", "-n", "tar", "-xzf", "-", "-C", guest_directory]
        .into_iter()
        .map(std::ffi::OsString::from)
        .collect::<Vec<_>>();
    let mut stream = transport.spawn_stream(&argv, crate::guest_transport::BULK_TRANSFER_LIMITS)?;
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut file = fs::File::open(archive)?;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        stream
            .write_all(&buffer[..count], deadline)
            .map_err(anyhow::Error::from)?;
    }
    stream.close_stdin();
    let status = stream.wait(deadline).map_err(anyhow::Error::from)?;
    if !status.success() {
        bail!("guest archive extraction failed ({status})");
    }
    Ok(())
}

fn guest_exec(
    transport: &crate::guest_transport::TartGuestTransport,
    argv: &[&str],
) -> Result<crate::guest_transport::ExecOutput> {
    use std::ffi::OsString;
    use std::time::Duration;
    let argv = argv.iter().map(OsString::from).collect::<Vec<_>>();
    transport.exec(
        &argv,
        None,
        crate::guest_transport::ExecLimits {
            timeout: Duration::from_secs(60),
            max_stdin_bytes: 0,
            max_stdout_bytes: 64 * 1024,
            max_stderr_bytes: 64 * 1024,
        },
    )
}

fn guest_exec_ok(
    transport: &crate::guest_transport::TartGuestTransport,
    argv: &[&str],
    action: &str,
) -> Result<()> {
    ensure_guest_success(guest_exec(transport, argv)?, action)
}

fn ensure_guest_success(output: crate::guest_transport::ExecOutput, action: &str) -> Result<()> {
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        bail!("cannot {action}: {} ({})", detail.trim(), output.status);
    }
    Ok(())
}

/// Return the path of the private runtime configuration for a named run.
pub fn runtime_config_path(state_dir: &Path, name: &str) -> PathBuf {
    state_dir.join("agent-runs").join(name).join("runtime.json")
}

fn attach_existing(ctx: &Ctx, identity: &RunIdentity) -> Result<i32> {
    let record = load_run_record(&ctx.state.dir, &identity.name)?
        .ok_or_else(|| anyhow!("owned run record is missing"))?;
    if !same_run_configuration(&record.identity, identity) {
        bail!("owned run identity changed before attach");
    }
    let runtime = crate::sandbox_runtime::RuntimeClient::connect(&runtime_config_path(
        &ctx.state.dir,
        &identity.name,
    ))?;
    let status = runtime.status()?;
    if !status.agent_running {
        bail!("agent session is no longer running; completed sessions are not resumed");
    }
    let profile = RunProfile::load(Path::new(&identity.profile_manifest_path))?;
    let cwd = profile.workspace_root.join(&identity.run_id);
    let spec = AgentLaunchSpec::pinned(identity, &profile, &cwd)?;
    crate::sandbox_session::attach(&runtime, &spec)
}

/// Attach to a live session only after confirming vmcrate ownership.
pub fn attach_named(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    let record = load_run_record(&ctx.state.dir, &name)?
        .ok_or_else(|| anyhow!("no vmcrate-owned agent run named '{name}'"))?;
    attach_existing(ctx, &record.identity)
}

/// Apply a host-mediated egress grant or revocation to an owned run.
pub fn policy(ctx: &Ctx, action: crate::cli::PolicyAction) -> Result<i32> {
    use crate::cli::PolicyAction;
    use std::time::Duration;
    enum Request {
        Allow { host: String, port: u16, ttl: u64 },
        Revoke { id: String },
    }
    let (raw_name, request) = match action {
        PolicyAction::Allow {
            name,
            host,
            port,
            ttl,
        } => (name, Request::Allow { host, port, ttl }),
        PolicyAction::Revoke { name, id } => (name, Request::Revoke { id }),
    };
    let name = ctx.normalize_name(&raw_name)?;
    let record = load_run_record(&ctx.state.dir, &name)?
        .ok_or_else(|| anyhow!("no vmcrate-owned agent run named '{name}'"))?;
    if record.identity.policy_profile_id != "host-mediated-v1" {
        bail!("egress policy commands require a host-mediated agent run");
    }
    if !matches!(record.phase, RunPhase::Ready | RunPhase::AgentRunning) {
        bail!(
            "agent run is not in a policy-ready phase ('{}')",
            record.phase.as_str()
        );
    }
    let runtime = crate::sandbox_runtime::RuntimeClient::connect(&runtime_config_path(
        &ctx.state.dir,
        &name,
    ))?;
    let status = runtime.status()?;
    if !status.transport_ready || !status.broker_ready || status.run_id != record.identity.run_id {
        bail!("the live sandbox broker does not match the owned run record");
    }
    match request {
        Request::Allow { host, port, ttl } => {
            let grant = runtime.grant_egress(&host, port, Duration::from_secs(ttl))?;
            println!(
                "grant {}: {}:{} until unix {}",
                grant.id, grant.hostname, grant.port, grant.expires_unix
            );
        }
        Request::Revoke { id } => {
            let removed = runtime.revoke_egress(&id)?;
            if !removed {
                bail!("network grant '{id}' was not active");
            }
            println!("network grant '{id}' revoked");
        }
    }
    Ok(0)
}

fn parse_minimum(value: &str, label: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .map_err(|_| anyhow!("configured {label} value '{value}' is not a positive integer"))
}

#[cfg(unix)]
fn check_free_space(path: &Path, minimum_gib: u64) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `path` is a live NUL-terminated C string and `stats` is a valid
    // writable statvfs structure. This is a read-only host filesystem query.
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return Err(Into::into(std::io::Error::last_os_error()));
    }
    let stats = unsafe { stats.assume_init() };
    let free = (stats.f_bavail as u128) * (stats.f_frsize as u128);
    let minimum = (minimum_gib as u128) * 1024 * 1024 * 1024;
    if free < minimum {
        bail!(
            "insufficient free space under VMCRATE_STATE_DIR: profile requires {minimum_gib} GiB"
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_free_space(_path: &Path, _minimum_gib: u64) -> Result<()> {
    bail!("cannot verify free space for this run profile on the current host")
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    #[cfg(unix)]
    use std::time::{SystemTime, UNIX_EPOCH};
    #[cfg(unix)]
    static NEXT_TEMP_STATE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[cfg(unix)]
    fn temp_state() -> (PathBuf, crate::state::State) {
        let root = std::env::temp_dir().join(format!(
            "vmcrate-run-identity-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_TEMP_STATE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let state = crate::state::State::new(root.join("state"));
        state.ensure().unwrap();
        (root, state)
    }

    #[test]
    fn kit_resources_match_plan_resources_and_actual_create_options() {
        let kit = crate::agent_kit::builtin_kits().unwrap().remove(0);
        let resources = RunResources {
            vcpus: kit.vcpus.to_string(),
            memory_mib: kit.memory_mib.to_string(),
            disk_gb: kit.disk_gb.to_string(),
        };
        // The plan serializes these same RunResources fields; creation maps
        // them into the exact options passed to create::run.
        let profile = RunProfile::load(&RunProfile::default_path()).unwrap();
        let create = run_create_opts("kit-test", &profile, &resources);
        assert_eq!(create.cpu.as_deref(), Some("2"));
        assert_eq!(create.memory.as_deref(), Some("4096"));
        assert_eq!(create.disk.as_deref(), Some("40"));
        assert_eq!(resources.vcpus, "2");
        assert_eq!(resources.memory_mib, "4096");
        assert_eq!(resources.disk_gb, "40");
    }

    fn identity() -> RunIdentity {
        RunIdentity {
            run_id: "0123456789abcdef0123456789abcdef".into(),
            name: "agent-run".into(),
            agent: "opencode".into(),
            agent_version: "2.5.1".into(),
            provider_id: "openai-dev".into(),
            provider_config_fingerprint: "sha256:config".into(),
            workspace: "/work/project".into(),
            workspace_commit: "commit-1".into(),
            workspace_tree: "tree-1".into(),
            workspace_snapshot_sha256: "sha256:snapshot".into(),
            workspace_tracked_file_count: 1,
            workspace_untracked_file_count: 0,
            workspace_ignored_file_count: 0,
            profile_manifest_path: "/profiles/agent.toml".into(),
            profile_id: "agent-linux-arm64-opencode".into(),
            profile_fingerprint: "sha256:profile".into(),
            image_digest: "sha256:image".into(),
            backend: "tart".into(),
            guest: "ubuntu-24.04/aarch64".into(),
            trust_mode: "trusted-alpha".into(),
            policy_profile_id: "trusted-direct-v1".into(),
            policy_hash: "sha256:policy".into(),
            workspace_fingerprint: "sha256:snapshot".into(),
            kit_id: String::new(),
            kit_version: 0,
            kit_hash: String::new(),
            skills: Vec::new(),
        }
    }

    #[test]
    fn skill_selection_rejects_unknown_and_duplicate() {
        assert!(validate_skill_selection(&["bogus".into()]).is_err());
        assert!(validate_skill_selection(&["code-review".into(), "code-review".into()]).is_err());
        assert!(validate_skill_selection(&["test-runner".into()]).is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn prepared_identity_roundtrips_under_private_state() {
        let (root, state) = temp_state();
        let expected = identity();
        save_prepared_identity(&state, &expected).unwrap();
        let loaded = load_identity(&state, "agent-run").unwrap().unwrap();
        assert_eq!(loaded, ("prepared".into(), expected));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let record = state.dir.join("agent-runs/agent-run/run.toml");
            assert_eq!(
                fs::metadata(&record).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(record.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn legacy_run_record_without_new_identity_fields_is_readable() {
        let expected = identity();
        let mut document = identity_document(&expected, RunPhase::Prepared);
        document
            .get_mut("identity")
            .unwrap()
            .as_table_mut()
            .unwrap()
            .remove("policy_hash");
        document
            .get_mut("identity")
            .unwrap()
            .as_table_mut()
            .unwrap()
            .remove("workspace_fingerprint");
        let loaded = decode_run_record(&toml::to_string(&document).unwrap(), "agent-run").unwrap();
        assert_eq!(loaded.identity.policy_hash, "");
        assert_eq!(loaded.identity.workspace_fingerprint, "");
    }

    #[test]
    fn run_record_codec_rejects_schema_scope_and_size_mismatches() {
        let expected = identity();
        let data = encode_run_record(&expected, RunPhase::Stopped).unwrap();
        assert_eq!(
            decode_run_record(&data, "agent-run").unwrap().identity,
            expected
        );
        assert!(
            decode_run_record(&data, "other-run")
                .unwrap_err()
                .to_string()
                .contains("name does not match")
        );
        let mut document = identity_document(&expected, RunPhase::Prepared);
        document["schema"] = 99.into();
        assert_eq!(
            decode_run_record(&toml::to_string(&document).unwrap(), "agent-run")
                .unwrap_err()
                .to_string(),
            "unsupported agent run record schema"
        );
        assert_eq!(
            decode_run_record(&"x".repeat(16 * 1024 + 1), "agent-run")
                .unwrap_err()
                .to_string(),
            "run record is too large"
        );
    }

    #[test]
    fn plan_document_shape_is_stable_and_has_no_credential_field() {
        let document = RunPlanDocument {
            schema_version: 1,
            requested: RequestedRun {
                agent: "codex".into(),
                provider: Some("dev".into()),
                workspace: "/work".into(),
                name: "run".into(),
                profile: "/profile".into(),
            },
            resolved: ResolvedRun {
                run_id: "a".repeat(32),
                vm_name: "run".into(),
                backend: "tart".into(),
                guest: "ubuntu-24.04/aarch64".into(),
                image: "img@sha256:x".into(),
                image_digest: "sha256:x".into(),
                vcpus: "4".into(),
                memory: "4096".into(),
                disk: "60".into(),
                workspace: "/work".into(),
                workspace_fingerprint: "sha256:w".into(),
                workspace_mode: "private snapshot".into(),
                mounts: Vec::new(),
                profile_id: "agent-linux-arm64".into(),
                profile_fingerprint: "sha256:p".into(),
                kit_id: None,
                kit_version: None,
                kit_hash: None,
                skills: Vec::new(),
                agent_argv: vec!["/usr/local/bin/codex".into()],
                provider: Some(PlannedProvider {
                    name: "dev".into(),
                    kind: "openai".into(),
                    model: "gpt-test".into(),
                    route: "/v1/responses".into(),
                }),
            },
            policy: RunPolicy {
                network_policy_id: "host-mediated-v1".into(),
                network_policy_hash: "sha256:policy".into(),
                grants: Vec::new(),
                trust_mode: "safe".into(),
                evidence: "unverified".into(),
                agent_policy_file: None,
                agent_policy_hash: None,
                agent_policy_rule_count: 0,
                agent_policy_enforcement: "not supplied".into(),
            },
            portable: PortableIntent {
                schema_version: 1,
                agent: "codex".into(),
                kit: PortableKit {
                    id: None,
                    version: None,
                    hash: None,
                },
                profile_id: "agent-linux-arm64".into(),
                profile_fingerprint: "sha256:p".into(),
                image_digest: "sha256:x".into(),
                policy_hash: "sha256:policy".into(),
                skills: Vec::new(),
                workspace_fingerprint: "sha256:w".into(),
                required_capabilities: Vec::new(),
                backend_evidence: BackendEvidence {
                    backend: "tart".into(),
                    guest: "ubuntu".into(),
                    verified: false,
                    reason: "plan only".into(),
                },
            },
            warnings: Vec::new(),
        };
        let json = serde_json::to_value(document).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["policy"]["evidence"], "unverified");
        assert!(
            json.get("requested").is_some()
                && json.get("resolved").is_some()
                && json.get("policy").is_some()
                && json.get("portable").is_some()
                && json.get("warnings").is_some()
        );
        let text = json.to_string();
        assert!(!text.contains("credential"));
        assert!(!text.contains("api-key"));
        assert_eq!(json["portable"]["backend_evidence"]["verified"], false);
        assert_eq!(json["portable"]["kit"]["id"], serde_json::Value::Null);
        assert_eq!(json["portable"]["policy_hash"], "sha256:policy");
    }

    #[test]
    fn legacy_record_without_skills_loads_empty_skill_list() {
        let mut document = identity_document(&identity(), RunPhase::Prepared);
        document["identity"]
            .as_table_mut()
            .unwrap()
            .remove("skills");
        let loaded = decode_run_record(&toml::to_string(&document).unwrap(), "agent-run").unwrap();
        assert!(loaded.identity.skills.is_empty());
    }

    #[test]
    fn plan_json_includes_skill_id_version_hash() {
        let skill = crate::skills::builtin_skills().unwrap().remove(0);
        let document = RunPlanDocument {
            schema_version: 1,
            requested: RequestedRun {
                agent: "opencode".into(),
                provider: None,
                workspace: "/work".into(),
                name: "run".into(),
                profile: "/profile".into(),
            },
            resolved: ResolvedRun {
                run_id: "a".repeat(32),
                vm_name: "run".into(),
                backend: "tart".into(),
                guest: "linux".into(),
                image: "image".into(),
                image_digest: "sha256:x".into(),
                vcpus: "4".into(),
                memory: "4096".into(),
                disk: "60".into(),
                workspace: "/work".into(),
                workspace_fingerprint: "sha256:w".into(),
                workspace_mode: "private".into(),
                mounts: Vec::new(),
                profile_id: "profile".into(),
                profile_fingerprint: "sha256:p".into(),
                kit_id: None,
                kit_version: None,
                kit_hash: None,
                skills: vec![PlannedSkill {
                    id: skill.id.clone(),
                    version: skill.version,
                    hash: skill.hash.clone(),
                }],
                agent_argv: vec!["agent".into()],
                provider: None,
            },
            policy: RunPolicy {
                network_policy_id: "p".into(),
                network_policy_hash: "sha256:p".into(),
                grants: Vec::new(),
                trust_mode: "safe".into(),
                evidence: "unverified".into(),
                agent_policy_file: None,
                agent_policy_hash: None,
                agent_policy_rule_count: 0,
                agent_policy_enforcement: "not supplied".into(),
            },
            portable: PortableIntent {
                schema_version: 1,
                agent: "opencode".into(),
                kit: PortableKit {
                    id: None,
                    version: None,
                    hash: None,
                },
                profile_id: "profile".into(),
                profile_fingerprint: "sha256:p".into(),
                image_digest: "sha256:x".into(),
                policy_hash: "sha256:p".into(),
                skills: vec![PlannedSkill {
                    id: skill.id.clone(),
                    version: skill.version,
                    hash: skill.hash.clone(),
                }],
                workspace_fingerprint: "sha256:w".into(),
                required_capabilities: Vec::new(),
                backend_evidence: BackendEvidence {
                    backend: "tart".into(),
                    guest: "linux".into(),
                    verified: false,
                    reason: "plan only".into(),
                },
            },
            warnings: Vec::new(),
        };
        let json = serde_json::to_value(document).unwrap();
        assert_eq!(json["resolved"]["skills"][0]["id"], skill.id);
        assert_eq!(json["resolved"]["skills"][0]["version"], skill.version);
        assert_eq!(json["resolved"]["skills"][0]["hash"], skill.hash);
        assert_eq!(json["portable"]["skills"][0]["hash"], skill.hash);
    }

    #[test]
    fn plan_run_id_is_deterministic_for_same_identity_inputs() {
        let value = identity();
        assert_eq!(deterministic_run_id(&value), deterministic_run_id(&value));
        let mut changed = value.clone();
        changed.workspace_fingerprint.push('x');
        assert_ne!(deterministic_run_id(&value), deterministic_run_id(&changed));
    }

    #[test]
    fn run_identity_compares_workspace_profile_and_trust_policy() {
        let expected = identity();
        let data = encode_run_record(&expected, RunPhase::Prepared).unwrap();
        let loaded = decode_run_record(&data, "agent-run").unwrap();
        assert_eq!(loaded.phase, RunPhase::Prepared);
        let loaded = loaded.identity;
        assert_eq!(loaded, expected);
        let mut changed = loaded.clone();
        changed.run_id = "fedcba9876543210fedcba9876543210".into();
        assert!(same_run_configuration(&changed, &expected));
        changed = loaded.clone();
        changed.workspace_tree = "changed-tree".into();
        assert_ne!(changed, expected);
        changed = loaded.clone();
        changed.policy_profile_id = "host-mediated-v1".into();
        changed.trust_mode = "safe".into();
        assert_ne!(changed, expected);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_run_records_are_not_read_or_reused() {
        use std::os::unix::fs::symlink;
        let (root, state) = temp_state();
        let outside = root.join("outside.toml");
        fs::write(&outside, "schema = 1\nphase = 'prepared'\n").unwrap();
        let dir = runs_root(&state).join("agent-run");
        fs::create_dir_all(&dir).unwrap();
        symlink(outside, dir.join("run.toml")).unwrap();
        assert!(load_identity(&state, "agent-run").is_err());
        let _ = fs::remove_dir_all(root);
    }
}
