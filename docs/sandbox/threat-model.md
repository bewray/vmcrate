# Threat model for the agent sandbox proposal

**Status:** proposal for architectural review; this is not a security certification or a description of shipped agent-sandbox functionality. It is grounded in the repository source visible on 2026-12-11. Productized `run`, workspace isolation, host-enforced egress, and credential brokering are not implemented by this proposal's existence.

Related proposals: [decision register](decision-register.md), [architecture baseline](architecture-baseline.md) (planned), [CLI contract](cli-contract.md) (planned), and [Tart egress feasibility](tart-egress-feasibility.md) (planned). The Russian implementation plan remains the phase source of truth: [agent sandbox plan](../agent-sandbox-plan.ru.md).

## Scope and security objectives

The architect accepted the proposed initial target as macOS ARM64 host, Tart, Linux ARM64 guest, OpenCode; that acceptance is a target selection, not proof of live support. Later safe-beta goals are considered separately. The model covers host filesystem and credentials, VM lifecycle and SSH control, a private workspace copy, guest network access, and optional Docker access. It does not assume the future architecture already exists.

For alpha, the practical objective is to keep ordinary agent edits in a reviewable guest-side workspace and avoid accidental host checkout changes. Alpha is for trusted workloads: it does **not** claim resistance to malicious guest root, prevention of data exfiltration, or safe credential use.

For a future beta, desired properties are host-controlled egress enforcement that guest root cannot bypass, narrowly scoped brokered credentials, and explicit separation from host Docker authority. These properties remain gates, not current guarantees. If enforcement cannot be demonstrated on the selected Tart path, safe-beta scope must be deferred or use a different host-controlled transport/backend.

## Adversaries and assumptions

In-scope adversarial behavior:

- Agent-generated or executed arbitrary code, including malicious prompt instructions embedded in source, documentation, issues, generated files, or build output (prompt injection).
- A malicious repository, including `.git/hooks`, build scripts, package lifecycle scripts, task runners, symlinks, and crafted diffs. Repository content is data until a user or implementation executes it; host-side git/build steps can turn it into code execution.
- A compromised guest process with guest root. Assume it can alter guest firewall, routes, resolver, local files, SSH keys available inside the guest, and any guest-held token; it can create tunnels and arbitrary network clients.
- A local user who can edit their host SSH configuration or VM state, or a process that can read the user's account. This proposal does not protect against compromise of the host account, hypervisor, kernel, Tart, or vmcrate itself.
- A guest process abusing any explicitly granted endpoint, token, forwarded socket, or port, even where the intended client is legitimate.

Trust assumptions for a future implementation must be explicit: host OS account and hypervisor are trusted; backend identity/status queries are meaningful; host state and private key permissions are correctly enforced; TLS validation and host-side policy are not bypassed by the guest. None of these assumptions proves isolation by itself.

## Assets

| Asset | Exposure / consequence |
|---|---|
| Host checkout, uncommitted and untracked work, ignored files, credentials in files | Disclosure, tampering, or loss if mounted writable, read by a host-side hook, or overwritten during apply. |
| Host account and filesystem reachable through privileged services | Account compromise or arbitrary host file access. Host Docker daemon access is commonly root-equivalent. |
| vmcrate state: VM metadata, SSH private key, pinned known-hosts, secrets and OAuth stores, logs, PID/forward records | Guest access to host state is a critical boundary failure. Logs and diagnostics must not reveal values. |
| Provider credentials and authorized user data | Token theft, unauthorized reads/writes, costly actions, or exfiltration. A short lifetime does not constrain authorized operations. |
| VM and project state | Unauthorized start/stop/delete, incorrect reuse, orphaned forwards, stale or false health status, loss of evidence needed to recover. |
| Network destinations and service budgets | Access to internal/link-local endpoints, metadata services, arbitrary Internet endpoints, or abuse of allowed APIs and quotas. |
| Docker daemon API | Control of host containers and potentially host filesystem; this is a privileged delegation. |
| Workspace diff and host apply target | Malicious path traversal, symlink escape, conflict overwrite, or execution of a patch's effects outside the intended project. |

## Trust boundaries and data flows

1. **Host CLI/state ↔ hypervisor/backend.** CLI operations create and mutate VMs and persist state. Capability preflight, serialization, durable transitions, confirmed stop, and recovery semantics are not yet sufficient for composed agent orchestration; see [baseline](architecture-baseline.md) when available and [P1 tasks](decision-register.md#bounded-p1-task-specifications).
2. **Host ↔ guest SSH.** SSH authenticates the host key and transports commands/secrets/forwards. Current `ssh_opts` selects a vmcrate key and known-hosts file, but does not disable ambient user SSH configuration. Existing `exec` passes the remote command as multiple OpenSSH arguments; OpenSSH's remote command handling does not establish preservation of an arbitrary argv vector. Treat the current path as unproven for command-boundary security.
3. **Host checkout ↔ private task workspace.** This is a proposed boundary, not an implemented feature. A writable host mount would expose host data and host edits directly to arbitrary guest code. Desired flow is a bounded private copy and reviewable diff; applying changes is an explicit host-side action with path validation, symlink defense, and conflict detection. Host-side operations must not run repository hooks/scripts merely to prepare or inspect the workspace.
4. **Guest ↔ network.** Guest firewall, DNS configuration, proxy environment, and guest-side allowlists are mutable by guest root and therefore cannot enforce a safe-beta egress boundary. A host-controlled choke point must be demonstrated for Tart, including IPv4/IPv6, DNS, IP literals, alternate routes, tunnels, redirects, and UDP/QUIC as relevant. See [Tart feasibility](tart-egress-feasibility.md) when available. Do not infer feasibility from guest iptables or a policy parser test.
5. **Guest ↔ credential broker/provider.** Current direct secret/OAuth delivery places credential bytes in the guest. A future broker should keep long-lived credentials host-side, authenticate a sandbox identity, and expose only provider-specific API operations. Universal transparent HTTPS MITM is out of scope: certificate pinning, mTLS, custom trust stores, non-HTTP protocols, and arbitrary TLS behavior make it an unsupported assumption. API-aware allowlists still permit abuse of allowed methods and data; constrain provider, account/identity, verbs, resources/path, expiry, rate and budget/quota, with revocation and secret-free audit.
6. **Guest ↔ host Docker daemon.** Current `docker enable` is opt-in and forwards the selected local Unix socket over SSH to the guest. This grants host daemon authority and is excluded from a safe sandbox guarantee. A private Docker daemon inside the guest is a separate future design.
7. **Host SSH config ↔ managed control path.** The user's `~/.ssh/config` is an ambient host-side execution/configuration input (for example ProxyCommand and forwarding settings). Interactive `vmcrate ssh` has compatibility expectations and currently uses the normal SSH configuration lookup. A future agent control transport needs an isolated explicit profile; do not globally change interactive shortcuts without a separate compatibility decision.

## Alpha and beta claims

| Claim | Functional alpha | Safe-beta target |
|---|---|---|
| Agent can run arbitrary code in guest | Yes; assume hostile guest root for analysis | Still assume hostile guest root. |
| Host checkout is untouched during agent work | Target only after private-copy workflow is implemented and validated; current mounts can expose host paths | Same, plus safe explicit apply and conflict/path checks. |
| Guest cannot reach arbitrary network destinations | Not claimed | Required only after host-side enforcement is demonstrated against root bypass on supported backend/host. |
| Long-lived provider credential stays out of guest | Not true for current direct secret/OAuth push; target for a broker | Required for brokered mode. Direct push remains explicit and outside the guarantee. |
| OAuth token safe from guest once pushed | No. Access token is copied into guest and can be read/used by guest processes | Brokered API flow only; short-lived direct token remains outside guarantee. |
| Host Docker access is safe for untrusted guest code | No; current feature is privileged opt-in | Not allowed in constrained mode. Private guest Docker daemon is distinct. |
| Guest root cannot affect host | Not claimed; hypervisor boundary assumed, host Docker forwarding breaks ordinary host-file boundary | Depends on hypervisor/backend isolation and absence of privileged host bridges; still no claim against host/kernel/backend compromise. |
| Prompt injection is prevented | No. Treat repository and agent input as untrusted | No general prevention claim; minimize authority and require review for host-side actions. |

## Known bypasses and residual risks

- Guest root can disable guest firewall and change DNS/routes; any guest-only policy is bypassable.
- A guest that receives a secret can read it regardless of file mode (including `0600` owned by its user) and use it until expiry/revocation. Wiping a file cannot erase copies, process memory, shell history, or data already exfiltrated.
- An API-aware broker's allowed endpoint can itself be an exfiltration or spend channel. An attacker may use permitted reads/writes, encode data into allowed fields, or consume quota. Provider scopes and per-sandbox budget, expiry, rate limits, revocation, and audit reduce authority but do not prove benign use.
- Host Docker socket forwarding is a privileged escape from the guest/host data boundary. Explicit opt-in is useful for trusted workloads, not a control against an adversary.
- If a project is mounted writable, guest root may change host files through it. If a host-side command runs hooks or project scripts, it may execute attacker-controlled code with host user authority.
- Applying a patch can exploit path traversal, symlink races, or conflicts unless implementation validates the full target set and rechecks at write time.
- Ambient SSH configuration can change local process execution, proxy routing, agent use, or forwarding. Current per-VM host-key pinning does not neutralize those options.
- Existing lifecycle operations can leave uncertain state or resources. A successful CLI return or a PID record is not proof that a guest is stopped/healthy or that all forwards are gone.
- No sandbox protects against host account compromise, malicious hypervisor/backend, host kernel vulnerabilities, physical access, or a user explicitly running untrusted repository scripts on the host.

## Evidence boundary

The implementation facts cited here are source observations, not independent verification of runtime behavior. The focused SSH checks use a fake SSH executable, local POSIX shell parsing, and local `ssh -G`; no SSH server or live VM was used. No check in this task establishes host egress enforcement, malicious guest-root resistance, or secure credential brokering. The phase plan describes intended acceptance criteria; it does not itself close those gates.
