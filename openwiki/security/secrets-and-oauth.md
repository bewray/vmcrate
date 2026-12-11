---
type: security concept
title: Secrets and OAuth Delivery
description: Host-only storage and controlled delivery of VM secrets, plus the OAuth PKCE flow that keeps refresh credentials on the host. Covers safe ingestion, redaction, SCP permissions, expiry, revocation, and cleanup failures.
tags: [secrets, oauth, pkce, security, virtual-machines]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-09T21:54:14.418Z
sources:
  - id: openwiki-source-f56ca67f7b6ef6f97844ab08
    resource: repo://src/commands/oauth.rs
  - id: openwiki-source-983fe33468aba1b8e8f23816
    resource: repo://src/commands/secret.rs
  - id: openwiki-source-2a737474d86fc75cc9d9694f
    resource: repo://src/config.rs
  - id: openwiki-source-0db902c87418400da78653df
    resource: repo://src/logging.rs
  - id: openwiki-source-a6558efee6d75213147423ac
    resource: repo://src/oauth.rs
  - id: openwiki-source-c4c6b74211def38730e50de9
    resource: repo://src/secrets.rs
  - id: openwiki-source-03e83d53810c2b47aee3578a
    resource: repo://src/state.rs
generated: { by: "openwiki/0.9.0", at: "2026-12-09T21:54:14.418Z" }
---

# Secrets and OAuth Delivery

`vmcrate` treats the host as the credential store. A guest may receive a deliberately delivered secret or short-lived OAuth access token, but it never receives the OAuth refresh token or client secret. Secret values must not be put in command arguments, logs, mounts, or guest-persistent refresh-credential files.

## Host-side secret lifecycle

The `secret` command has two ingestion paths:

```sh
printf '%s' "$TOKEN" | vmcrate secret VM set API_TOKEN
vmcrate secret VM setf TLS_CERT ./client.p12
```

`set` reads all bytes from stdin and removes trailing CR/LF bytes (so a pipe from `echo` does not add a newline). `setf` reads the named file. Neither path accepts a secret value as an argv argument. Names are single path-safe tokens: letters, digits, `_`, `-`, `.`, and `@`; empty values, dotfiles, and path separators are rejected. Binary values are supported by the file path.

Each value is atomically written under `$STATE_DIR/secrets/<vm>/<KEY>` with mode `0600`; the per-VM directory is created as needed. `secret list` exposes only names and byte sizes. `secret rm` removes the host copy and attempts to remove the guest copy when the VM is running. `secret wipe` removes the entire guest secret directory while retaining host copies for a later push.

Values are registered in an in-process redaction registry when stored (and when parsed from OAuth responses). Audit and logging paths replace registered values with `***` and collapse entries to one line. Audit events record operations, names, scopes, and sizes, never credential contents. The host secret and OAuth directories are outside the mount boundary and are explicitly denied as mount targets; they must not be made available through a guest mount.

## SCP delivery and cleanup

`secret push` requires a running VM with an IP and an installed SSH key. It first creates the guest directory (`~/vmcrate-secrets`, platform-selected) and sets it to `0700`. It then uses `scp` in `BatchMode`, one host file at a time, and sets each delivered file to `0600` over SSH. A failed SSH/SCP command stops the operation and reports that the SSH key may need installation; already delivered files are not implicitly rolled back, so use `secret wipe` to clean the guest before retrying.

```mermaid
sequenceDiagram
    participant Operator
    participant Host as Host state
    participant SSH as SSH and SCP
    participant Guest
    Operator->>Host: set or setf secret
    Host->>Host: atomic 0600 write and register for redaction
    Operator->>Host: secret push
    Host->>SSH: mkdir and chmod 700
    loop each selected secret
        Host->>SSH: scp host file
        SSH->>Guest: copy file
        Host->>SSH: chmod 600 guest file
    end
    SSH-->>Host: success or failure
    Operator->>Host: rm or wipe
    Host->>SSH: best-effort guest removal
```

*This sequence shows that values move from host storage to the guest only through the SSH/SCP delivery step.*

A single secret can be selected with `vmcrate secret VM push --key API_TOKEN`; without `--key`, all host-stored secrets for that VM are delivered. Removing a host secret is not a substitute for wiping a previously delivered copy: `rm` attempts the corresponding guest removal, while `wipe` is the explicit all-secrets cleanup operation. If the VM is stopped, there is no guest copy to clean and removal reports no guest action.

## OAuth authorization and token custody

Configure a provider through the `OAUTH_*` configuration fields (built-in endpoint catalogs exist for supported providers; custom providers supply their endpoints). Provider names become file names and therefore must start with an ASCII alphanumeric and contain only ASCII letters, digits, `_`, or `-`. Auth, token, and optional revocation endpoints must be HTTPS, except loopback HTTP allowed for local providers. An incomplete provider configuration fails when that provider is used rather than breaking unrelated commands.

`vmcrate oauth VM login PROVIDER` binds an ephemeral listener on `127.0.0.1`, constructs a redirect URI for that port, and displays/opens an authorization URL. The authorization-code flow uses a random `state` CSRF value and PKCE S256: the verifier stays on the host for the exchange, while the challenge is sent in the URL. The one-shot callback accepts only a code with the expected state; probes or mismatches receive `400`, and the wait fails closed after the configurable wait period (`VMCRATE_OAUTH_WAIT_SECONDS`, default 300 seconds).

```mermaid
sequenceDiagram
    participant User
    participant Host as Host OAuth command
    participant Browser
    participant IdP as OAuth provider
    participant Guest
    User->>Host: oauth VM login PROVIDER
    Host->>Host: bind loopback and create state plus PKCE
    Host->>Browser: authorization URL with challenge
    Browser->>IdP: authorize
    IdP->>Browser: redirect with code and state
    Browser->>Host: loopback callback
    Host->>Host: verify state
    Host->>IdP: token POST with code and verifier via curl stdin
    IdP-->>Host: access and optional refresh token
    Host->>Host: save authorization as 0600 JSON
    User->>Host: oauth VM push PROVIDER
    Host->>Host: refresh if within 60-second expiry margin
    Host->>Guest: deliver OAUTH_PROVIDER_TOKEN as 0600 secret
    Note over Host,Guest: refresh token and client secret remain on host
```

*This sequence shows host-only authorization, refresh, and delivery of an access token.*

The authorization record is `$STATE_DIR/oauth/<vm>/<provider>.json`, atomically written with mode `0600` in a `0700` directory. It contains access token, refresh token, scopes, and timestamps; `oauth list` reports provider, scopes, and expiry status but never token values. The token exchange uses `curl --data-binary @-`: form data, including authorization code, verifier, refresh token, and client secret, is written to curl's stdin rather than argv or the process list. Endpoint validation prevents arbitrary non-HTTPS destinations.

## Push, expiry, logout, and failure behavior

`vmcrate oauth VM push PROVIDER` loads the host authorization and refuses to proceed if none exists. An access token is treated as expired 60 seconds before its provider-declared expiry. If possible, it refreshes on the host, preserves the old refresh token when the provider omits a replacement, saves the new record, and then stores the access token through the ordinary secret channel as `OAUTH_<PROVIDER>_TOKEN`. Thus the guest sees only the access token file at `~/vmcrate-secrets/OAUTH_<PROVIDER>_TOKEN`, with `0600` permissions. A missing refresh token or failed refresh requires a new login; a failed SCP push can leave a partial delivery and should be followed by `oauth VM wipe PROVIDER`.

`oauth logout` performs best-effort RFC 7009 access-token revocation when a provider has a configured revocation endpoint. Revocation failure is warned but does not prevent deletion of the host authorization. Logout removes the host record; it deliberately tells the operator to run `oauth VM wipe PROVIDER` separately because guest cleanup is an independent boundary. `oauth wipe` removes the host access-token staging secret and best-effort removes the guest token; it does not remove the refresh-token authorization record unless logout is used.

Operationally, a token can therefore be revoked or expire while a guest copy still exists. Treat guest cleanup as explicit lifecycle work, and do not use a guest mount to share `$STATE_DIR/secrets` or `$STATE_DIR/oauth`. The relevant focused tests cover PKCE’s RFC 7636 known answer, key/provider-name validation, `0600` storage, binary secret round trips, redaction, and rejection of malformed or empty secret inputs.
