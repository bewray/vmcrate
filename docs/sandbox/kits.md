# Built-in agent kits

`vmcrate kits list [--json]` and `vmcrate kits show NAME [--json]` inspect the
local built-in catalog. JSON uses `schema_version: 1` and a `kits` array. Each
entry contains `id`, `version`, `agent`, `profile_manifest_path`,
`profile_fingerprint`, `image_digest`, resource defaults, `network_policy_id`,
`description`, `required_capabilities`, and a deterministic `sha256:` hash.

The version-1 catalog contains `codex`, `opencode`, and `codex-local`. They all
reuse `guest/agent-linux-arm64/profile.toml`; the local variant identifies a
local-provider configuration capability. Codex kits require a configured
provider. `run --kit NAME` resolves agent and profile from the kit. Supplying
`--agent` or `--profile` with `--kit` is an error. Without `--kit`, `--agent`
remains required and `--profile` remains optional.

The catalog is compiled into vmcrate and has no network or external registry
resolution. It contains no credentials. Image and agent artifacts are pinned
by the shared profile, whose fingerprint and image digest are checked when a
kit is resolved. A kit hash identifies canonical metadata; it does not attest
that an image was built safely or independently verified. The bundled profile
also records source and live-validation limitations, so a pinned digest must
not be treated as a security certification.
