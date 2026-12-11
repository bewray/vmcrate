# Secrets and OAuth

## Secrets

Values are stored under `$STATE_DIR/secrets` with restrictive permissions. `set` reads stdin; `setf` reads a file. Delivery uses scp to `~/vmcrate-secrets/KEY` with mode 0600.

```bash
printf '%s' "$NPM_TOKEN" | vmcrate secret dev set NPM_TOKEN
vmcrate secret dev list
vmcrate secret dev push --key NPM_TOKEN
vmcrate secret dev rm NPM_TOKEN
vmcrate secret dev wipe
```

The token is never passed as a command-line argument. Lists and audit records show key names and sizes, not values.

## OAuth

Configure a provider in `~/.config/vmcrate/config.toml`, then run `vmcrate oauth dev login PROVIDER`. The refresh token stays on the host. `push` refreshes if needed and sends only a short-lived access token; `wipe` removes the guest copy.

```toml
[oauth_github]
client_id = "Iv1…"
client_secret = "…"
scopes = "repo read:user"   # a space/comma string, not a TOML array
```

Register a loopback callback (`http://127.0.0.1/callback`; GitHub accepts any loopback port). `oauth <vm> list` prints `PROVIDER SCOPES OBTAINED EXPIRES REFRESH`; `REFRESH` is `yes`/`no`. GitHub publishes no RFC 7009 revocation endpoint, so `logout` warns and only removes the local copy.

An already waiting browser login is not canceled by `logout`; if it later completes, it stores a new local authorization. Cancel that CLI flow, or run `logout` again after it completes. Logout removes the matching local authorization and attempts provider revocation, but provider-side revocation is best effort and depends on the provider's token-family behavior. A late refresh response after overlapping logout is discarded and is not stored or pushed.

Inspect `vmcrate oauth dev --help` and configuration examples in the source before configuring provider endpoints. Never paste an access or refresh token into issue reports.
