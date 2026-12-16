//! `oauth` — host-side OAuth2 authorization and delivery of short-lived
//! access tokens into the guest.
//!
//! The security boundary mirrors the secrets model: authorization code +
//! PKCE happen in the host's browser with a one-shot loopback redirect, the
//! refresh token and client secret never leave `$STATE_DIR/oauth` (0o600,
//! never mountable), and the guest only ever receives the access token — as
//! a regular secret file it can `rm`/`wipe` away.
//!
//! Messages follow the sibling `secret` command style (plain format!/bail!),
//! audit lines follow `logs/audit.log`.

use crate::cli::OauthAction;
use crate::ctx::Ctx;
use crate::oauth;
use crate::ui;
use anyhow::Result;
use std::net::TcpListener;

/// Manage OAuth authorization and access tokens for a VM.
pub fn run(ctx: &Ctx, raw_name: &str, action: Option<OauthAction>) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    match action.unwrap_or(OauthAction::List) {
        OauthAction::List => list(ctx, &name),
        OauthAction::Login { provider } => login(ctx, &name, &provider),
        OauthAction::Logout { provider } => logout(ctx, &name, &provider),
        OauthAction::Push { provider } => push(ctx, &name, &provider),
        OauthAction::Wipe { provider } => wipe(ctx, &name, &provider),
    }
}

/// The secret key an access token is delivered under.
fn token_key(provider: &str) -> String {
    format!("OAUTH_{}_TOKEN", provider.to_ascii_uppercase())
}

fn require_private_login_store() -> Result<()> {
    // StoreLock's private host token storage is Unix-only. Refuse before
    // opening the browser or exchanging a code that we cannot safely store.
    anyhow::ensure!(
        cfg!(unix),
        "OAuth login is unsupported without private host token storage"
    );
    Ok(())
}

fn login(ctx: &Ctx, name: &str, provider_name: &str) -> Result<i32> {
    require_private_login_store()?;
    let provider = ctx.cfg.oauth_provider(provider_name)?;
    let (verifier, challenge) = oauth::pkce_pair()?;
    let state = oauth::random_token()?;
    // bind first: the ephemeral loopback port is part of the redirect_uri
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");
    let url = oauth::build_auth_url(&provider, &redirect_uri, &challenge, &state);
    ui::info(format!(
        "authorize '{provider_name}' for '{name}' in the browser:\n  {url}"
    ));
    open_browser(&url);
    ui::info(format!(
        "waiting for the OAuth redirect on 127.0.0.1:{port} (up to {}s)...",
        oauth::wait_seconds()
    ));
    let code = oauth::wait_for_code(listener, &state, oauth::wait_seconds())?;
    ui::info("exchanging the authorization code (PKCE)...");
    let ts = oauth::authorize(&provider, &code, &redirect_uri, &verifier)?;
    oauth::save(&ctx.state, name, provider_name, &ts)?;
    crate::logging::audit(
        "oauth_authorized",
        name,
        &format!("provider={provider_name} scopes={}", ts.scopes),
    );
    ui::info(format!(
        "authorized '{provider_name}' for '{name}' (scopes: {}) — the refresh token stays on the host",
        if ts.scopes.is_empty() {
            "-"
        } else {
            &ts.scopes
        }
    ));
    ui::info(format!(
        "deliver a short-lived access token: vmcrate oauth {name} push {provider_name}"
    ));
    Ok(0)
}

/// Open the system browser; a missing helper is only a warning — the URL is
/// on screen and any browser can use it.
fn open_browser(url: &str) {
    let helper = match crate::platform::detect_host() {
        crate::platform::HostOs::Macos => "open",
        _ => "xdg-open",
    };
    let ok = std::process::Command::new(helper)
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        ui::warn(format!(
            "cannot open the browser ({helper}) — open the URL above manually"
        ));
    }
}

fn list(ctx: &Ctx, name: &str) -> Result<i32> {
    let providers = oauth::providers_for_checked(&ctx.state, name)?;
    if providers.is_empty() {
        ui::info(format!(
            "no OAuth authorizations for '{name}' — add one: vmcrate oauth {name} login <provider>"
        ));
        return Ok(0);
    }
    println!("PROVIDER  SCOPES  OBTAINED  EXPIRES  REFRESH");
    let now = oauth::now_unix();
    for p in providers {
        let line = match oauth::load(&ctx.state, name, &p) {
            Ok(Some(ts)) => {
                let obtained = fmt_ts(ts.obtained_at);
                let expires = if ts.expires_at == 0 {
                    "no expiry".to_string()
                } else if ts.is_expired(now) {
                    "expired".to_string()
                } else {
                    format!("in {}s", ts.expires_in(now))
                };
                let refresh = if ts.refresh_token.is_empty() {
                    "no"
                } else {
                    "yes"
                };
                format!(
                    "{p}  {}  {obtained}  {expires}  {refresh}",
                    if ts.scopes.is_empty() {
                        "-"
                    } else {
                        &ts.scopes
                    }
                )
            }
            _ => format!("{p}  (unreadable token file — logout and login again)"),
        };
        println!("{line}");
    }
    Ok(0)
}

fn fmt_ts(unix: i64) -> String {
    jiff::Timestamp::from_second(unix)
        .map(|t| t.strftime("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|_| unix.to_string())
}

fn logout(ctx: &Ctx, name: &str, provider_name: &str) -> Result<i32> {
    let provider = ctx.cfg.oauth_provider(provider_name)?;
    let Some(snapshot) = oauth::snapshot(&ctx.state, name, provider_name)? else {
        ui::info(format!("'{provider_name}' is not authorized for '{name}'"));
        return Ok(0);
    };
    let ts = &snapshot.token;
    // best-effort RFC 7009 revocation — the provider may invalidate the token
    if provider.revocation_url.is_empty() {
        ui::warn(
            "the provider declares no revocation endpoint — only the local host copy is removed",
        );
    } else {
        let mut failed = false;
        for (token, hint) in oauth::revocation_tokens(ts) {
            match oauth::revoke(&provider, &provider.revocation_url, token, hint) {
                Ok(()) => ui::info(format!("the provider revoked the {hint}")),
                Err(e) => {
                    failed = true;
                    ui::warn(format!(
                        "revocation of the {hint} failed (the local tokens go anyway): {e:#}"
                    ));
                }
            }
        }
        if failed {
            ui::warn(
                "some provider tokens may remain valid until they expire or are revoked directly",
            );
        }
    }
    oauth::remove_authorization(&ctx.state, name, provider_name, &snapshot.authorization_id)?;
    crate::logging::audit("oauth_removed", name, &format!("provider={provider_name}"));
    ui::info(format!(
        "authorization '{provider_name}' removed from the host — the guest copy, if any, is wiped separately: vmcrate oauth {name} wipe {provider_name}"
    ));
    Ok(0)
}

fn push(ctx: &Ctx, name: &str, provider_name: &str) -> Result<i32> {
    let provider = ctx.cfg.oauth_provider(provider_name)?;
    let Some(snapshot) = oauth::snapshot(&ctx.state, name, provider_name)? else {
        anyhow::bail!(
            "'{provider_name}' is not authorized for '{name}' — authorize first: vmcrate oauth {name} login {provider_name}"
        );
    };
    let now = oauth::now_unix();
    let ts = if snapshot.token.is_expired(now) {
        let ts = &snapshot.token;
        if ts.refresh_token.is_empty() {
            anyhow::bail!(
                "the access token for '{provider_name}' expired and there is no refresh token — authorize again: vmcrate oauth {name} login {provider_name}"
            );
        }
        ui::info("the access token expired — refreshing (the refresh token stays on the host)...");
        let claim = oauth::claim_refresh(&ctx.state, name, provider_name, &snapshot)?;
        let fresh = match oauth::refresh(&provider, ts) {
            Ok(fresh) => fresh,
            Err(error) => {
                oauth::fail_refresh(&ctx.state, name, provider_name, &claim)?;
                return Err(error);
            }
        };
        let committed = oauth::complete_refresh(&ctx.state, name, provider_name, &claim, &fresh)?;
        crate::logging::audit(
            "oauth_refreshed",
            name,
            &format!("provider={provider_name}"),
        );
        committed.token
    } else {
        snapshot.token
    };
    // the access token travels through the regular secret channel (0600,
    // scp, redaction) — the refresh token does not take part at all
    let key = token_key(provider_name);
    crate::secrets::store_bytes(&ctx.state, name, &key, ts.access_token.as_bytes())?;
    crate::secrets::push(&ctx.cfg, &ctx.state, name, Some(&key))?;
    let ttl = if ts.expires_at == 0 {
        "no expiry declared".to_string()
    } else {
        format!("valid ~{}s", ts.expires_in(now).max(0))
    };
    crate::logging::audit(
        "oauth_pushed",
        name,
        &format!("provider={provider_name} key={key} ({ttl})"),
    );
    ui::info(format!(
        "access token delivered as {key} ({ttl}) — the refresh token never left the host"
    ));
    Ok(0)
}

fn wipe(ctx: &Ctx, name: &str, provider_name: &str) -> Result<i32> {
    ctx.cfg.oauth_provider(provider_name)?;
    let key = token_key(provider_name);
    let host_gone = crate::secrets::remove(&ctx.state, name, &key)?;
    match crate::secrets::remove_in_guest(&ctx.cfg, &ctx.state, name, &key) {
        Ok(true) => ui::info(format!("the guest copy of '{key}' removed")),
        Ok(false) => ui::info("the VM is not running — nothing to clean in the guest"),
        Err(e) => ui::warn(format!("the guest copy was not removed: {e:#}")),
    }
    if host_gone {
        crate::logging::audit("oauth_wiped", name, &format!("provider={provider_name}"));
        ui::info(format!("the host copy of '{key}' removed"));
    } else {
        ui::info(format!("no delivered token '{key}' on the host"));
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_key_naming_is_stable_and_valid() {
        assert_eq!(token_key("github"), "OAUTH_GITHUB_TOKEN");
        assert_eq!(token_key("My-IdP"), "OAUTH_MY-IDP_TOKEN");
        // the derived name must pass the secret key validation
        assert!(crate::secrets::valid_key(&token_key("github")));
        assert!(crate::secrets::valid_key(&token_key("my-idp")));
    }
}

#[cfg(all(test, not(unix)))]
mod unsupported_host_tests {
    #[test]
    fn oauth_login_requires_private_host_storage() {
        let error = super::require_private_login_store().unwrap_err();
        assert!(error.to_string().contains("private host token storage"));
    }
}
