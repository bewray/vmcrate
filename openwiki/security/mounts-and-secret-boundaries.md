---
type: security concept
title: Mount Admission, Sanitization, and Secret Boundaries
description: Canonicalized host-directory admission, alias validation, secret scanning, and sanitized read-only mounts. Explains hard-denied roots, force and warn behavior, audit events, and why host secret and OAuth stores cannot be mounted.
tags: [mount-security, secrets, oauth, sanitization, audit]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-67073a148da77c30d6a1f6c0
    resource: repo://src/backends/tart.rs
  - id: openwiki-source-0700e13d86afa6cc54326ea9
    resource: repo://src/commands/mount.rs
  - id: openwiki-source-929f74b2e3d602bbb3e78e6a
    resource: repo://src/commands/start.rs
  - id: openwiki-source-597ac34c06343b23b8eadf82
    resource: repo://src/commands/sync.rs
  - id: openwiki-source-2a737474d86fc75cc9d9694f
    resource: repo://src/config.rs
  - id: openwiki-source-848900cafda8009dc3f6b031
    resource: repo://src/mounts.rs
  - id: openwiki-source-3a6ff89030cacfe8ee730edf
    resource: repo://src/sanitize.rs
  - id: openwiki-source-2a2a673a83d054852841cab6
    resource: repo://src/security.rs
  - id: openwiki-source-03e83d53810c2b47aee3578a
    resource: repo://src/state.rs
  - id: openwiki-source-dbaf3ff383e44ea9d571b364
    resource: repo://tests/security.rs
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# Mount Admission, Sanitization, and Secret Boundaries

A host directory is not mountable merely because it exists. Mount admission is deliberately fail-closed: the path is canonicalized first, hard-denied zones and host-only stores are checked, and only then is the canonical path compared with the configured `ALLOWED_MOUNT_ROOTS` whitelist. The same policy is checked again when a VM starts, so a saved mount cannot bypass a later policy change.

The mount surface is exposed by `vmcrate create --mount`, `vmcrate mount <name> add`, and the repeatable `--path PATH[:ALIAS][:ro][:force][:sanitize]` syntax. Mounts are recorded in `<name>.mounts` as host, alias, and flags; they are applied on the next start. See [VM lifecycle](../workflows/vm-lifecycle.md) for the surrounding start sequence and [configuration and diagnostics](../operations/configuration-and-diagnostics.md) for configuration precedence.

## Admission decision

<!-- openwiki: mermaid parse failed and this diagram was converted to a text fence so it does not break rendering. Fix the diagram source and restore the mermaid fence. Parser error: Heuristic: a semicolon inside a label breaks rendering; rephrase the label. -->
```text
flowchart TD
    A["mount request"] --> B["parse path and flags"]
    B --> C["canonicalize path before matching"]
    C --> D{"resolvable directory?"}
    D -->|no| X["deny and audit mount_denied"]
    D -->|yes| E{"system zone, home, secrets, or OAuth store?"}
    E -->|yes| X
    E -->|no| F{"inside canonical ALLOWED_MOUNT_ROOTS?"}
    F -->|no| X
    F -->|yes| G{"sanitize flag?"}
    G -->|yes| H["build full secret-free copy"]
    G -->|no| I["bounded secret scan"]
    I --> J{"findings?"}
    J -->|no| K["admit and audit mount_allowed"]
    J -->|yes| L{"warn policy or force?"}
    L -->|no| X
    L -->|yes| K
    H --> M["mount copy read-only; audit admission"]
```

This flow shows the fail-closed mount admission path, including canonicalization before matching, audit outcomes, and the exclusion of secret and OAuth stores. A sanitized request skips the deny/warn secret decision only because its copy is scanned without the policy scan's depth and pruning limits; it still must pass the path boundary checks.

### Path boundaries and canonicalization

`security::is_mount_allowed` calls filesystem canonicalization before any comparison. This resolves `..` and symlinks, preventing a path that syntactically appears below an allowed root from escaping through an alias. Unresolvable paths are denied and audited. Allowed roots themselves are canonicalized and must be directories; containment is exact-root-or-slash-prefixed containment, not a loose string prefix (so `/optfoo` does not match `/opt`).

System zones supplied by the platform policy and the host home directory itself are always denied. `force` cannot override this boundary; descendants are governed by the canonical whitelist unless they fall into another hard-denied zone. The configured state directory's `secrets` and `oauth` roots are also denied, including subdirectories, even if an administrator accidentally places the state directory below an allowed mount root. The OAuth exclusion is important because the OAuth store contains refresh-token material; it is a host-only boundary, not merely a secret filename pattern.

### Alias and mount record invariants

`parse_mount_specs` accepts an existing directory and the `PATH[:ALIAS][:ro][:force][:sanitize]` flags. Explicit aliases are checked for duplicates within one command. At registration, the host path is canonicalized and an empty alias becomes the directory's final component. `check_mount_alias` permits only up to 64 characters made from ASCII letters, digits, `_`, `-`, and `.`, starting with an alphanumeric or `_`; this prevents traversal, dotfile, option-like, and shell-sensitive guest names. An alias cannot be rebound to a different host across restarts, although updating the same host and alias is allowed.

## Secret-pattern policy

The default `SECRET_PATTERNS` set includes credential-bearing directories and files such as `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.env`, `.git-credentials`, private-key names, `*.pem`, `*.p12`, `*.pfx`, `*.keystore`, `*.jks`, `credentials*`, and `secrets*`. Patterns are configurable through the configuration's secret-pattern setting; `SECRET_POLICY` defaults to `deny`, with `warn` as the permissive alternative, and `SECRET_SCAN_DEPTH` defaults to 4.

The normal policy scanner is intentionally bounded and prunes helper or heavy directories including `.git`, `node_modules`, virtual environments, `target`, build output, caches, `Pods`, and `.tox`. `.env.example`, `.env.sample`, and `.env.template` are exempt. Source-code suffixes such as `.rs`, `.go`, `.py`, `.ts`, and `.java` are also exempt from name-based `secrets*` and `credentials*` matches, while data formats such as `secrets.yaml` and `credentials.json` remain findings. This is a filename policy, not content inspection: a hardcoded token inside ordinary source is outside this scanner's contract.

With `deny`, findings reject the mount and the error offers removal, a sanitized copy, `--force`, or `VMCRATE_SECRET_POLICY=warn`. With `warn`, the mount proceeds after warning. `force` is an explicit knowing-risk bypass for secret findings only; it does not bypass canonicalization, the whitelist, system zones, or secret/OAuth store exclusions. Findings and decisions are written to the audit stream as `mount_allowed` or `mount_denied`, with reasons such as `outside ALLOWED_MOUNT_ROOTS`, `system zone`, `secrets storage`, `oauth token store`, and the policy plus finding count.

## Sanitized copies

`sanitize` is the safer way to expose a project that contains credentials. It creates `$STATE_DIR/sync/<name>/<alias>` with `rsync -a --delete`, using exclusions generated by an unbounded, unpruned scan. The full walk matters: unlike the cheap policy scan, it catches secret-named files inside `node_modules`, build trees, and other helper directories. Exclusions are anchored to the copy root, so the original host directory is not modified.

The copy is built immediately by `mount add` and refreshed before every VM start; an `rsync` failure aborts the operation/start rather than starting with an uncertain copy. `vmcrate sync <name>` refreshes all saved sanitized mounts on demand. The Tart backend maps the copy—not the original host path—with `--dir=<alias>:<copy>:ro`; sanitized mounts are therefore read-only in the guest and guest changes never flow back. A regular `ro` mount instead exposes the original canonical host directory read-only, while an unflagged mount is writable subject to the backend's mount behavior.

The sanitized copy is a data boundary, not a token store. The original path is still checked against allowed roots and hard-denied zones, and the copy is regenerated with deletion enabled so removed source files do not remain as stale data. Keep credentials in the host-only stores rather than relying on a mount scan to protect them.

## Host-only secret and OAuth stores

`State::secrets_root()` is `$STATE_DIR/secrets`; per-VM secret files live below it with restrictive permissions. `State::oauth_root()` is `$STATE_DIR/oauth`; provider authorization files contain refresh tokens. `security::is_mount_allowed` canonicalizes both roots when possible and rejects any candidate whose canonical path is inside either root. This is intentionally independent of `SECRET_PATTERNS`: changing patterns, selecting `warn`, or adding `force` cannot turn either store into guest-visible data.

This separation also clarifies the operational boundary: mounts are for project directories, sanitized copies are for controlled project views, and secret/OAuth stores are for host-side credential ownership. For VM state and persistence context, see [VM state and persistence](../architecture/vm-state-and-persistence.md). Focused tests in `tests/security.rs` and the module tests cover whitelist containment, system-zone rejection, scan depth and pruning, exemptions, deny/warn/force behavior, alias safety, and sanitized-copy exclusions.

## Safe change points

When changing this area, preserve the ordering: canonicalize before containment matching, apply hard denials before the whitelist result, and re-check saved mounts at start. Keep the policy scanner bounded for admission latency but keep sanitized-copy scanning unbounded and unpruned. Any new host-resident credential store needs an explicit hard exclusion, not only a new filename glob. Finally, retain audit events for both successful and rejected decisions so an operational diagnosis can distinguish an invalid path, a boundary violation, and a secret-policy finding.
