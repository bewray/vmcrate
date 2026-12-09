//! OAuth2 for guests: host-side authorization and token custody.
//!
//! Security model (why this is safe for agent sandboxes):
//! - authorization happens on the HOST — Authorization Code + PKCE (RFC 7636)
//!   with a one-shot loopback redirect (`127.0.0.1:<ephemeral>`); the guest
//!   takes no part in the browser flow at all;
//! - `refresh_token` and `client_secret` NEVER leave the host: they live in
//!   `$STATE_DIR/oauth/<vm>/<provider>.json` (0o600), a directory the mount
//!   policy denies like the secrets storage;
//! - the guest receives only short-lived access tokens, delivered through the
//!   regular secret channel (`~/vmcrate-secrets/OAUTH_<PROVIDER>_TOKEN`,
//!   chmod 600) and removable with `oauth wipe`;
//! - token values are registered for log redaction and never travel through
//!   argv: the token-exchange POST body goes to `curl` via stdin, so nothing
//!   secret is visible in `ps`.
//!
//! The implementation is deliberately dependency-free: PKCE uses `sha2` (in
//! the dependency tree), the token exchange shells out to `curl` (present on
//! macOS/Linux hosts) with the body on stdin, and the flat token-response JSON
//! is parsed by a minimal extractor — no HTTP stack, no TLS in-process.

use crate::state::State;
use anyhow::{Context as _, Result, bail};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A token counts as expired this many seconds before its real expiry, so a
/// push never delivers a token that dies in the middle of the agent's run.
pub const EXPIRY_MARGIN_SECONDS: i64 = 60;

/// How long `login` waits for the provider redirect
/// (`VMCRATE_OAUTH_WAIT_SECONDS` shortens it — a test knob).
const DEF_WAIT_SECONDS: u64 = 300;

/// One stored authorization (host-side only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSet {
    pub access_token: String,
    /// Empty when the provider did not issue one (some providers only return
    /// it on the first consent).
    pub refresh_token: String,
    pub scopes: String,
    /// Unix seconds.
    pub obtained_at: i64,
    /// Unix seconds; 0 = the provider declared no expiry.
    pub expires_at: i64,
}

/// Provider names become file names under `$STATE_DIR/oauth/<vm>/` — the same
/// whitelist as VM names.
pub fn check_provider_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("provider name is empty");
    }
    let ok = name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if !ok {
        bail!("provider name '{name}': use letters, digits, '_' and '-' (it becomes a file name)");
    }
    Ok(())
}

// ---------- randomness ----------

/// Random bytes from the OS entropy pool — fail closed, no fallbacks.
fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .with_context(|| "cannot read the OS entropy pool (/dev/urandom)")?;
    Ok(buf)
}

/// URL-safe base64 without padding (RFC 4648 §5) — the PKCE and `state`
/// alphabet.
pub fn base64url(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(T[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(T[n as usize & 63] as char);
        }
    }
    out
}

/// A random URL-safe token (the OAuth `state` CSRF guard).
pub fn random_token() -> Result<String> {
    Ok(base64url(&random_bytes(32)?))
}

/// PKCE pair (RFC 7636): the verifier stays with the exchange, the S256
/// challenge travels in the authorize URL.
pub fn pkce_pair() -> Result<(String, String)> {
    let verifier = base64url(&random_bytes(64)?);
    let digest = Sha256::digest(verifier.as_bytes());
    Ok((verifier, base64url(&digest)))
}

// ---------- minimal flat-JSON handling (no serde by design) ----------

/// Extract a top-level string field from a flat JSON object. Handles the
/// standard escapes; nested objects/arrays are out of scope on purpose —
/// token-endpoint responses are flat.
pub fn json_str_field(src: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut rest = src;
    loop {
        let pos = rest.find(&needle)?;
        let after = rest[pos + needle.len()..].trim_start();
        let after = after.strip_prefix(':')?.trim_start();
        if let Some(v) = after.strip_prefix('"') {
            return Some(json_unescape(take_string(v)));
        }
        // the same key text re-appeared with a non-string value — keep scanning
        rest = after;
    }
}

/// Scan a JSON string literal starting at `src` (after the opening quote) and
/// return its raw contents up to the closing unescaped quote.
fn take_string(src: &str) -> &str {
    let mut esc = false;
    for (i, c) in src.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        match c {
            '\\' => esc = true,
            '"' => return &src[..i],
            _ => {}
        }
    }
    src
}

fn json_unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut it = raw.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{8}'),
            Some('f') => out.push('\u{c}'),
            Some('/') => out.push('/'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('u') => {
                let hex: String = it.by_ref().take(4).collect();
                if let Ok(cp) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(cp)
                {
                    out.push(ch);
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    out
}

/// Extract a top-level number field (`expires_in`).
pub fn json_num_field(src: &str, key: &str) -> Option<i64> {
    let needle = format!("\"{key}\"");
    let pos = src.find(&needle)?;
    let after = src[pos + needle.len()..].trim_start();
    let after = after.strip_prefix(':')?.trim_start();
    let end = after
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(after.len());
    after[..end].parse().ok()
}

/// JSON string escaping for the token file we write ourselves.
pub fn escape_json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ---------- token persistence (host-side, 0o600) ----------

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl TokenSet {
    /// Seconds until expiry (negative when expired); `i64::MAX` when the
    /// provider declared no expiry.
    pub fn expires_in(&self, now: i64) -> i64 {
        if self.expires_at == 0 {
            i64::MAX
        } else {
            self.expires_at - now
        }
    }

    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at != 0 && now >= self.expires_at - EXPIRY_MARGIN_SECONDS
    }

    /// The exact storage format (flat JSON we both write and read).
    pub fn to_json(&self) -> String {
        format!(
            "{{\"access_token\":\"{}\",\"refresh_token\":\"{}\",\"scopes\":\"{}\",\"obtained_at\":{},\"expires_at\":{}}}",
            escape_json_string(&self.access_token),
            escape_json_string(&self.refresh_token),
            escape_json_string(&self.scopes),
            self.obtained_at,
            self.expires_at,
        )
    }

    pub fn from_json(src: &str) -> Result<Self> {
        let access_token = json_str_field(src, "access_token")
            .filter(|v| !v.is_empty())
            .context("corrupt OAuth token file: no access_token")?;
        if access_token.chars().any(char::is_control) {
            bail!("corrupt OAuth token file: control characters in access_token");
        }
        Ok(Self {
            access_token,
            refresh_token: json_str_field(src, "refresh_token").unwrap_or_default(),
            scopes: json_str_field(src, "scopes").unwrap_or_default(),
            obtained_at: json_num_field(src, "obtained_at").unwrap_or(0),
            expires_at: json_num_field(src, "expires_at").unwrap_or(0),
        })
    }
}

/// The stored authorization for one VM/provider, if any.
pub fn load(state: &State, vm: &str, provider: &str) -> Result<Option<TokenSet>> {
    let f = state.oauth_file(vm, provider);
    if !f.is_file() {
        return Ok(None);
    }
    let src =
        std::fs::read_to_string(&f).with_context(|| format!("cannot read {}", f.display()))?;
    Ok(Some(TokenSet::from_json(&src)?))
}

/// Persist the authorization (0o600, atomic; the directory is created 0o700).
pub fn save(state: &State, vm: &str, provider: &str, ts: &TokenSet) -> Result<()> {
    crate::fsx::write_bytes_atomic(
        &state.oauth_file(vm, provider),
        ts.to_json().as_bytes(),
        0o600,
    )
}

/// Remove the stored authorization; false when there was none.
pub fn remove(state: &State, vm: &str, provider: &str) -> Result<bool> {
    let f = state.oauth_file(vm, provider);
    if !f.is_file() {
        return Ok(false);
    }
    std::fs::remove_file(&f)?;
    Ok(true)
}

/// Authorized provider names for one VM (from the `*.json` files).
pub fn providers_for(state: &State, vm: &str) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(state.oauth_dir(vm))
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .filter_map(|e| {
                    e.path()
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

// ---------- URL helpers ----------

/// Endpoints are HTTPS everywhere except the loopback (local test IdPs and
/// self-hosted providers behind 127.0.0.1). Everything else fails closed —
/// `file://`, `http://` to random hosts and friends never reach curl.
pub fn validate_endpoint_url(url: &str, field: &str) -> Result<()> {
    let loopback = url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost")
        || url.starts_with("http://[::1]");
    if url.starts_with("https://") || loopback {
        if url.chars().any(char::is_whitespace) {
            bail!("{field}='{url}': whitespace is not allowed in a URL");
        }
        return Ok(());
    }
    bail!("{field}='{url}': must be https:// (or loopback http://127.0.0.1 for local providers)")
}

/// Percent-encoding for query keys/values and the form body (RFC 3986
/// unreserved characters stay raw).
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*b as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Query-value decoding for the loopback callback (`+` is a space there).
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(b) => {
                        out.push(b);
                        i += 3;
                    }
                    None => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The authorize URL (response_type=code, PKCE S256, state).
pub fn build_auth_url(
    provider: &crate::config::OauthProvider,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
) -> String {
    let scopes = provider.scopes.join(" ");
    format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        provider.auth_url,
        percent_encode(&provider.client_id),
        percent_encode(redirect_uri),
        percent_encode(&scopes),
        percent_encode(state),
        percent_encode(challenge),
    )
}

// ---------- token exchange (curl, body on stdin) ----------

/// One POST to the token endpoint. The form body travels via stdin
/// (`--data-binary @-`) so no secret value is visible in argv/`ps`; every
/// parameter value is registered for log redaction.
pub fn token_request(
    provider: &crate::config::OauthProvider,
    params: &[(&str, &str)],
) -> Result<String> {
    for (k, v) in params {
        if *k != "grant_type" {
            crate::secrets::register(v);
        }
    }
    let body = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "30",
            "-X",
            "POST",
            &provider.token_url,
            "-H",
            "Accept: application/json",
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            // the body (code, verifier, refresh token, client secret) travels
            // via stdin — nothing secret is visible in argv or `ps`
            "--data-binary",
            "@-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn curl for the OAuth token request")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(body.as_bytes())
            .with_context(|| "failed to send the OAuth request body to curl")?;
    }
    let out = child
        .wait_with_output()
        .context("failed to run curl for the OAuth token request")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!(
            "the OAuth token request to {} failed ({}): {}",
            provider.token_url,
            out.status,
            err.trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Parse a token-endpoint response (or an error body) into a [`TokenSet`].
pub fn parse_token_response(body: &str, now: i64) -> Result<TokenSet> {
    if let Some(err) = json_str_field(body, "error") {
        let descr = json_str_field(body, "error_description").unwrap_or_default();
        bail!("the provider rejected the OAuth exchange: {err} {descr}");
    }
    let access_token = json_str_field(body, "access_token")
        .filter(|v| !v.is_empty())
        .with_context(|| "the token response has no access_token")?;
    if access_token.chars().any(char::is_control) {
        bail!("the token response contains control characters — refusing it");
    }
    let refresh_token = json_str_field(body, "refresh_token").unwrap_or_default();
    let scopes = json_str_field(body, "scope").unwrap_or_default();
    let expires_at = json_num_field(body, "expires_in")
        .map(|secs| now + secs)
        .unwrap_or(0);
    crate::secrets::register(&access_token);
    crate::secrets::register(&refresh_token);
    Ok(TokenSet {
        access_token,
        refresh_token,
        scopes,
        obtained_at: now,
        expires_at,
    })
}

/// The authorization-code exchange (PKCE verifier included).
pub fn authorize(
    provider: &crate::config::OauthProvider,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
) -> Result<TokenSet> {
    let body = token_request(
        provider,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", &provider.client_id),
            ("code_verifier", verifier),
            ("client_secret", &provider.client_secret),
        ],
    )?;
    parse_token_response(&body, now_unix())
}

/// Refresh an authorization (RFC 6749 §6). A response without a new refresh
/// token keeps the existing one; scopes fall back to the stored ones.
pub fn refresh(provider: &crate::config::OauthProvider, current: &TokenSet) -> Result<TokenSet> {
    if current.refresh_token.is_empty() {
        bail!("no refresh token stored — authorize again");
    }
    let body = token_request(
        provider,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &current.refresh_token),
            ("client_id", &provider.client_id),
            ("client_secret", &provider.client_secret),
        ],
    )?;
    let mut next = parse_token_response(&body, now_unix())?;
    if next.refresh_token.is_empty() {
        next.refresh_token = current.refresh_token.clone();
    }
    if next.scopes.is_empty() {
        next.scopes = current.scopes.clone();
    }
    Ok(next)
}

/// Best-effort RFC 7009 revocation (`logout`, when the provider publishes a
/// revocation endpoint; failures are not fatal — the local tokens go anyway).
pub fn revoke(provider: &crate::config::OauthProvider, url: &str, token: &str) -> Result<()> {
    let temp = crate::config::OauthProvider {
        token_url: url.to_string(),
        ..provider.clone()
    };
    token_request(
        &temp,
        &[
            ("token", token),
            ("client_id", &provider.client_id),
            ("client_secret", &provider.client_secret),
        ],
    )?;
    Ok(())
}

// ---------- the one-shot loopback redirect ----------

/// Serve exactly one useful redirect: accept connections until one carries
/// `code` with the expected `state`, answer every probe, return the code.
/// Mismatched/absent state gets a 400 and the wait continues (browsers probe
/// favicons); the overall deadline fails closed.
pub fn wait_for_code(
    listener: TcpListener,
    expected_state: &str,
    wait_seconds: u64,
) -> Result<String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(wait_seconds);
    listener
        .set_nonblocking(true)
        .context("cannot switch the callback socket to non-blocking")?;
    loop {
        if std::time::Instant::now() >= deadline {
            bail!(
                "timed out waiting for the OAuth redirect on the loopback port — authorize again"
            );
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                // BSD semantics: the accepted socket inherits the listener's
                // non-blocking flag — clear it or the byte-by-byte request
                // read below dies on the first WouldBlock (empty 400-less
                // close, exactly the bug the login test caught)
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                if let Some(query) = read_request_query(&mut stream) {
                    let params = parse_query(&query);
                    let code = params
                        .iter()
                        .find(|(k, _)| k == "code")
                        .map(|(_, v)| v.clone());
                    let state = params
                        .iter()
                        .find(|(k, _)| k == "state")
                        .map(|(_, v)| v.clone());
                    if let Some(code) = code
                        && state.as_deref() == Some(expected_state)
                    {
                        respond(
                            &mut stream,
                            "200 OK",
                            "authorized — you can close this window and return to the terminal",
                        );
                        return Ok(code);
                    }
                    respond(
                        &mut stream,
                        "400 Bad Request",
                        "vmcrate: missing or mismatched OAuth state — use the link from the terminal",
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e).context("callback listener failed"),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Read one HTTP request head; the query string of the request line is all we
/// care about. Errors/timeouts yield None and the probe is answered 400.
fn read_request_query(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") || buf.len() > 16 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let line = head.lines().next()?;
    let target = line.split_whitespace().nth(1)?;
    let (_, query) = target.split_once('?')?;
    Some(query.to_string())
}

/// `a=1&b=2` → [(a,1),(b,2)] (decoded).
fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(p), String::new()),
        })
        .collect()
}

fn respond(stream: &mut TcpStream, status: &str, body: &str) {
    let page = format!(
        "HTTP/1.0 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(page.as_bytes());
    let _ = stream.flush();
}

/// The wait window for the redirect.
pub fn wait_seconds() -> u64 {
    std::env::var("VMCRATE_OAUTH_WAIT_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEF_WAIT_SECONDS)
}

/// File mode check helper for tests: the storage file must be 0o600.
#[cfg(test)]
pub fn file_mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OauthProvider;

    fn provider(token_url: &str) -> OauthProvider {
        OauthProvider {
            name: "testidp".into(),
            client_id: "cid".into(),
            client_secret: String::new(),
            auth_url: "https://idp.test/authorize".into(),
            token_url: token_url.into(),
            revocation_url: String::new(),
            scopes: vec!["repo".into()],
        }
    }

    #[test]
    fn base64url_matches_rfc7636_known_answer() {
        // the exact test vector from RFC 7636 Appendix B
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let digest = Sha256::digest(verifier.as_bytes());
        assert_eq!(
            base64url(&digest),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn pkce_pair_is_url_safe_and_consistent() {
        let (verifier, challenge) = pkce_pair().unwrap();
        assert!((43..=128).contains(&verifier.len()), "{verifier}");
        assert!(
            verifier
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~')),
            "{verifier}"
        );
        // S256: challenge = base64url(sha256(verifier))
        let digest = Sha256::digest(verifier.as_bytes());
        assert_eq!(challenge, base64url(&digest));
        assert_ne!(pkce_pair().unwrap().0, verifier, "two pairs differ");
    }

    #[test]
    fn json_extraction_handles_escapes_and_numbers() {
        let src = r#"{"access_token":"a\"b\\c\nd","token_type":"bearer","expires_in":3600,"refresh_token":""}"#;
        assert_eq!(json_str_field(src, "access_token").unwrap(), "a\"b\\c\nd");
        assert_eq!(json_num_field(src, "expires_in").unwrap(), 3600);
        assert_eq!(json_str_field(src, "refresh_token").unwrap(), "");
        assert_eq!(json_str_field(src, "missing"), None);
        // a key that appears as a substring of another key must not match it
        let tricky = r#"{"x_access_token":"no","access_token":"yes"}"#;
        assert_eq!(json_str_field(tricky, "access_token").unwrap(), "yes");
    }

    #[test]
    fn token_response_parsing_including_errors() {
        let now = 1_700_000_000;
        let ok = parse_token_response(
            r#"{"access_token":"at","refresh_token":"rt","scope":"repo read:org","expires_in":3600}"#,
            now,
        )
        .unwrap();
        assert_eq!(ok.access_token, "at");
        assert_eq!(ok.refresh_token, "rt");
        assert_eq!(ok.expires_at, now + 3600);
        assert!(!ok.is_expired(now));
        assert!(ok.is_expired(now + 3600), "the margin counts as expired");

        // an error body fails with the provider's message
        let err = parse_token_response(r#"{"error":"bad_verification_code"}"#, now).unwrap_err();
        assert!(err.to_string().contains("bad_verification_code"), "{err}");

        // no access_token — refuse
        assert!(parse_token_response(r#"{"token_type":"bearer"}"#, now).is_err());
        // a control character in the token — refuse
        assert!(parse_token_response(r#"{"access_token":"a\nb"}"#, now).is_err());

        // no expires_in → no known expiry (GitHub-style non-expiring tokens)
        let noexp = parse_token_response(r#"{"access_token":"at"}"#, now).unwrap();
        assert_eq!(noexp.expires_at, 0);
        assert!(!noexp.is_expired(now + 100_000));
    }

    #[test]
    fn token_store_roundtrip_is_0600() {
        let base = std::env::var("HOME").unwrap();
        let dev = std::path::Path::new(&base).join("Dev");
        let dir = crate::testutil::TempDir::new(&dev, "vmcrate-oauth-store");
        let state = State::new(dir.path());
        let ts = TokenSet {
            access_token: "at\"quote".into(),
            refresh_token: "rt\\slash".into(),
            scopes: "repo, read".into(),
            obtained_at: 111,
            expires_at: 222,
        };
        save(&state, "sandbox-vm", "testidp", &ts).unwrap();
        let f = state.oauth_file("sandbox-vm", "testidp");
        assert_eq!(file_mode(&f), 0o600, "the token file must be private");
        let back = load(&state, "sandbox-vm", "testidp").unwrap().unwrap();
        assert_eq!(back, ts);
        assert_eq!(back.expires_in(100), 122);
        assert!(remove(&state, "sandbox-vm", "testidp").unwrap());
        assert!(load(&state, "sandbox-vm", "testidp").unwrap().is_none());
        assert_eq!(providers_for(&state, "sandbox-vm"), Vec::<String>::new());
    }

    #[test]
    fn endpoint_validation_fails_closed() {
        validate_endpoint_url("https://idp.test/token", "TOKEN_URL").unwrap();
        validate_endpoint_url("http://127.0.0.1:8642/token", "TOKEN_URL").unwrap();
        validate_endpoint_url("http://localhost:9/token", "TOKEN_URL").unwrap();
        for bad in [
            "http://idp.test/token",
            "ftp://idp.test",
            "file:///etc/passwd",
            "",
            "https://idp.test/ token",
        ] {
            assert!(
                validate_endpoint_url(bad, "TOKEN_URL").is_err(),
                "must reject: {bad}"
            );
        }
    }

    #[test]
    fn percent_encode_decode_roundtrip() {
        assert_eq!(percent_encode("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(percent_decode("a%20b%26c%3Dd"), "a b&c=d");
        assert_eq!(percent_decode("a+b"), "a b");
        assert_eq!(percent_decode("100%"), "100%");
    }

    #[test]
    fn auth_url_carries_pkce_and_state() {
        let p = provider("https://idp.test/token");
        let url = build_auth_url(&p, "http://127.0.0.1:52525/callback", "CH", "ST");
        assert!(url.starts_with("https://idp.test/authorize?"), "{url}");
        assert!(url.contains("response_type=code"), "{url}");
        assert!(url.contains("client_id=cid"), "{url}");
        assert!(
            url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A52525%2Fcallback"),
            "{url}"
        );
        assert!(url.contains("scope=repo"), "{url}");
        assert!(url.contains("state=ST"), "{url}");
        assert!(url.contains("code_challenge=CH"), "{url}");
        assert!(url.contains("code_challenge_method=S256"), "{url}");
    }

    #[test]
    fn provider_names_are_path_safe() {
        assert!(check_provider_name("github").is_ok());
        assert!(check_provider_name("my-idp_2").is_ok());
        assert!(check_provider_name("").is_err());
        assert!(check_provider_name("../evil").is_err());
        assert!(check_provider_name("a b").is_err());
        assert!(check_provider_name(".hidden").is_err());
    }

    #[test]
    fn query_parsing_decodes_and_preserves_order() {
        let q = parse_query("code=a%20b&state=s%2Ft&junk");
        assert_eq!(q[0], ("code".into(), "a b".into()));
        assert_eq!(q[1], ("state".into(), "s/t".into()));
        assert_eq!(q[2], ("junk".into(), "".into()));
    }

    /// The loopback server is real TCP — the test plays the browser.
    #[test]
    fn wait_for_code_accepts_the_right_state_only() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(|| wait_for_code(listener, "ST-1", 10).unwrap());
        // a probe without the state must be answered 400 and not end the wait
        let mut bad = TcpStream::connect(("127.0.0.1", port)).unwrap();
        bad.write_all(b"GET /callback?code=X HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        let _ = bad.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.0 400"), "{resp}");
        // the real redirect completes the wait
        let mut good = TcpStream::connect(("127.0.0.1", port)).unwrap();
        good.write_all(b"GET /callback?code=THE-CODE&state=ST-1 HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        let _ = good.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.0 200"), "{resp}");
        assert_eq!(server.join().unwrap(), "THE-CODE");
    }
}
