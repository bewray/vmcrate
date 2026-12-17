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

/// A token plus the host-side generation used to reject stale refreshes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSnapshot {
    pub token: TokenSet,
    pub authorization_id: String,
    pub revision: u64,
    pub refresh_claim: Option<String>,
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
    crate::os_entropy::fill(&mut buf)?;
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
    serde_json::from_str::<serde_json::Value>(src)
        .ok()?
        .get(key)?
        .as_str()
        .map(str::to_string)
}

/// Extract a top-level number field (`expires_in`).
pub fn json_num_field(src: &str, key: &str) -> Option<i64> {
    serde_json::from_str::<serde_json::Value>(src)
        .ok()?
        .get(key)?
        .as_i64()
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

fn read_snapshot(state: &State, vm: &str, provider: &str) -> Result<Option<TokenSnapshot>> {
    let f = state.oauth_file(vm, provider);
    if !f.is_file() {
        return Ok(None);
    }
    let src =
        std::fs::read_to_string(&f).with_context(|| format!("cannot read {}", f.display()))?;
    decode_snapshot(&src).map(Some)
}

const INVALID_METADATA: &str =
    "corrupt OAuth token file: unsupported or invalid vmcrate generation metadata";

fn present_metadata<'de, D, T>(reader: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    T::deserialize(reader).map(Some)
}

#[derive(serde::Deserialize)]
struct StoredMetadata {
    #[serde(
        default,
        deserialize_with = "present_metadata",
        rename = "_vmcrate_store_version"
    )]
    version: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present_metadata",
        rename = "_vmcrate_authorization_id"
    )]
    authorization_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "present_metadata",
        rename = "_vmcrate_revision"
    )]
    revision: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present_metadata",
        rename = "_vmcrate_refresh_claim"
    )]
    refresh_claim: Option<String>,
    #[serde(flatten)]
    other_fields: std::collections::BTreeMap<String, serde::de::IgnoredAny>,
}

/// Same decoder used by locked Unix reads and portable synthetic tests.
/// Absent metadata is legacy; malformed or partial metadata is never legacy.
fn decode_snapshot(src: &str) -> Result<TokenSnapshot> {
    let token = TokenSet::from_json(src)?;
    let fields: StoredMetadata =
        serde_json::from_str(src).map_err(|_| anyhow::anyhow!(INVALID_METADATA))?;
    if fields
        .other_fields
        .keys()
        .any(|key| key.starts_with("_vmcrate_"))
    {
        bail!(INVALID_METADATA);
    }
    let valid_id = |id: &str| !id.is_empty() && !id.chars().any(char::is_control);
    match (
        fields.version,
        fields.authorization_id,
        fields.revision,
        fields.refresh_claim,
    ) {
        (None, None, None, None) => Ok(TokenSnapshot {
            token,
            authorization_id: String::new(),
            revision: 0,
            refresh_claim: None,
        }),
        (Some(1), Some(id), Some(revision), claim)
            if revision <= i64::MAX as u64
                && valid_id(&id)
                && claim.as_deref().is_none_or(valid_id) =>
        {
            Ok(TokenSnapshot {
                token,
                authorization_id: id,
                revision,
                refresh_claim: claim,
            })
        }
        _ => bail!(INVALID_METADATA),
    }
}

fn encode_snapshot(snapshot: &TokenSnapshot) -> String {
    let json = snapshot.token.to_json();
    format!(
        "{},\"_vmcrate_store_version\":1,\"_vmcrate_authorization_id\":\"{}\",\"_vmcrate_revision\":{}{}",
        &json[..json.len() - 1],
        escape_json_string(&snapshot.authorization_id),
        snapshot.revision,
        snapshot
            .refresh_claim
            .as_ref()
            .map(|claim| format!(
                ",\"_vmcrate_refresh_claim\":\"{}\"",
                escape_json_string(claim)
            ))
            .unwrap_or_default()
            + "}"
    )
}

fn new_authorization_id() -> Result<String> {
    Ok(random_bytes(16)?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Refuse OAuth operations before touching config, the store, or a provider
/// on hosts which cannot guarantee private token storage.
pub fn require_private_host_storage() -> Result<()> {
    if !cfg!(unix) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "OAuth is unsupported without private host token storage",
        )
        .into());
    }
    Ok(())
}

fn lock_token_store(
    state: &State,
    vm: &str,
    provider: &str,
) -> Result<crate::store_lock::StoreLock> {
    require_private_host_storage()?;
    crate::store_lock::StoreLock::oauth(state, vm, provider)
}

/// The stored authorization for one VM/provider, if any.
pub fn load(state: &State, vm: &str, provider: &str) -> Result<Option<TokenSet>> {
    let _lock = lock_token_store(state, vm, provider)?;
    Ok(read_snapshot(state, vm, provider)?.map(|snapshot| snapshot.token))
}

/// Read and upgrade a legacy file to an authorization/revision envelope.
/// The lock is released when the returned snapshot is dropped.
pub fn snapshot(state: &State, vm: &str, provider: &str) -> Result<Option<TokenSnapshot>> {
    let _lock = lock_token_store(state, vm, provider)?;
    let Some(mut snapshot) = read_snapshot(state, vm, provider)? else {
        return Ok(None);
    };
    if snapshot.authorization_id.is_empty() {
        snapshot.authorization_id = new_authorization_id()?;
        write_snapshot(state, vm, provider, &snapshot)?;
    }
    Ok(Some(snapshot))
}

/// Persist a single-owner claim before making the provider refresh request.
/// Claims have no automatic expiry because a takeover cannot fence a paused
/// HTTP request at the provider.
pub fn claim_refresh(
    state: &State,
    vm: &str,
    provider: &str,
    expected: &TokenSnapshot,
) -> Result<TokenSnapshot> {
    let _lock = lock_token_store(state, vm, provider)?;
    let Some(mut current) = read_snapshot(state, vm, provider)? else {
        bail!("OAuth authorization changed while refreshing; run login again");
    };
    require_refresh_claimable(&current, expected)?;
    current.refresh_claim = Some(new_authorization_id()?);
    write_snapshot(state, vm, provider, &current)?;
    Ok(current)
}

fn require_refresh_claimable(current: &TokenSnapshot, expected: &TokenSnapshot) -> Result<()> {
    if current.authorization_id != expected.authorization_id
        || current.revision != expected.revision
    {
        bail!("OAuth authorization changed while refreshing; reload and retry");
    }
    if current.refresh_claim.is_some() {
        bail!(
            "another refresh is in progress or was interrupted; run logout and login again to recover"
        );
    }
    Ok(())
}

/// Commit the response only while the exact persistent refresh claim remains.
pub fn complete_refresh(
    state: &State,
    vm: &str,
    provider: &str,
    claim: &TokenSnapshot,
    token: &TokenSet,
) -> Result<TokenSnapshot> {
    let _lock = lock_token_store(state, vm, provider)?;
    let Some(current) = read_snapshot(state, vm, provider)? else {
        bail!("OAuth authorization changed while refreshing; run login again");
    };
    let committed = committed_refresh(current, claim, token)?;
    write_snapshot(state, vm, provider, &committed)?;
    Ok(committed)
}

fn committed_refresh(
    current: TokenSnapshot,
    claim: &TokenSnapshot,
    token: &TokenSet,
) -> Result<TokenSnapshot> {
    if current.authorization_id != claim.authorization_id
        || current.revision != claim.revision
        || current.refresh_claim != claim.refresh_claim
        || claim.refresh_claim.is_none()
    {
        bail!("OAuth authorization changed while refreshing; the stale response was discarded");
    }
    let revision = current
        .revision
        .checked_add(1)
        .context("OAuth token revision overflow")?;
    if revision > i64::MAX as u64 {
        bail!("OAuth token revision overflow");
    }
    Ok(TokenSnapshot {
        token: token.clone(),
        authorization_id: current.authorization_id,
        revision,
        refresh_claim: None,
    })
}

/// Clear a failed request's claim, but never touch a replacement login.
pub fn fail_refresh(state: &State, vm: &str, provider: &str, claim: &TokenSnapshot) -> Result<()> {
    let _lock = lock_token_store(state, vm, provider)?;
    let Some(mut current) = read_snapshot(state, vm, provider)? else {
        return Ok(());
    };
    if current.authorization_id == claim.authorization_id
        && current.refresh_claim == claim.refresh_claim
        && claim.refresh_claim.is_some()
    {
        current.refresh_claim = None;
        write_snapshot(state, vm, provider, &current)?;
    }
    Ok(())
}

/// Remove the local authorization only if it is still the same login. A
/// concurrent refresh of that authorization is allowed; a replacement login
/// is retained.
pub fn remove_authorization(
    state: &State,
    vm: &str,
    provider: &str,
    expected_id: &str,
) -> Result<bool> {
    let _lock = lock_token_store(state, vm, provider)?;
    let Some(current) = read_snapshot(state, vm, provider)? else {
        return Ok(false);
    };
    require_same_logout(&current, expected_id)?;
    std::fs::remove_file(state.oauth_file(vm, provider))?;
    Ok(true)
}

fn require_same_logout(current: &TokenSnapshot, expected_id: &str) -> Result<()> {
    if current.authorization_id != expected_id {
        bail!("OAuth authorization changed during logout; the newer login was kept");
    }
    Ok(())
}

fn write_snapshot(state: &State, vm: &str, provider: &str, snapshot: &TokenSnapshot) -> Result<()> {
    crate::fsx::write_bytes_atomic(
        &state.oauth_file(vm, provider),
        encode_snapshot(snapshot).as_bytes(),
        0o600,
    )
}

/// Persist the authorization (0o600, atomic; the directory is created 0o700).
pub fn save(state: &State, vm: &str, provider: &str, ts: &TokenSet) -> Result<()> {
    let _lock = lock_token_store(state, vm, provider)?;
    write_snapshot(
        state,
        vm,
        provider,
        &TokenSnapshot {
            token: ts.clone(),
            authorization_id: new_authorization_id()?,
            revision: 0,
            refresh_claim: None,
        },
    )
}

/// Remove the stored authorization; false when there was none.
#[cfg(test)]
#[cfg(unix)]
pub fn remove(state: &State, vm: &str, provider: &str) -> Result<bool> {
    let _lock = lock_token_store(state, vm, provider)?;
    let f = state.oauth_file(vm, provider);
    if !f.is_file() {
        return Ok(false);
    }
    std::fs::remove_file(&f)?;
    Ok(true)
}

/// Authorized provider names for one VM (from the `*.json` files).
#[cfg(test)]
#[cfg(unix)]
pub fn providers_for(state: &State, vm: &str) -> Vec<String> {
    providers_for_checked(state, vm).unwrap_or_default()
}

/// List provider names while honoring each provider's short file lock.
pub fn providers_for_checked(state: &State, vm: &str) -> Result<Vec<String>> {
    require_private_host_storage()?;
    let entries = match std::fs::read_dir(state.oauth_dir(vm)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut out: Vec<String> = entries
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| {
            e.path()
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
        })
        .collect();
    out.sort();
    let mut present = Vec::with_capacity(out.len());
    for provider in &out {
        let _lock = lock_token_store(state, vm, provider)?;
        let path = state.oauth_file(vm, provider);
        if path.exists() {
            // Ensure the listed file can be read as a complete atomic snapshot.
            let _ = read_snapshot(state, vm, provider)?;
            present.push(provider.clone());
        }
    }
    Ok(present)
}

// ---------- URL helpers ----------

/// Endpoints are HTTPS everywhere except the loopback (local test IdPs and
/// self-hosted providers behind 127.0.0.1). Everything else fails closed —
/// `file://`, `http://` to random hosts and friends never reach curl.
pub fn validate_endpoint_url(url: &str, field: &str) -> Result<()> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("{field}: whitespace and control characters are not allowed in the URL");
    }
    let (scheme, rest) = url
        .split_once("://")
        .with_context(|| format!("{field}: URL must include a scheme and authority"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        bail!("{field}: URL must have a host and must not contain user information");
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed
            .split_once(']')
            .with_context(|| format!("{field}: malformed IPv6 host"))?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("{field}: malformed IPv6 host");
        }
        let port = if tail.is_empty() {
            None
        } else {
            Some(
                tail.strip_prefix(':')
                    .with_context(|| format!("{field}: malformed port"))?,
            )
        };
        (format!("[{host}]"), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host.to_string(), Some(port)),
            Some(_) => bail!("{field}: IPv6 hosts must be enclosed in brackets"),
            None => (authority.to_string(), None),
        }
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':'))
        || port.is_some_and(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        bail!("{field}: malformed host or port");
    }
    let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    if scheme == "https" || (scheme == "http" && loopback) {
        return Ok(());
    }
    bail!("{field}: must be https:// (or loopback http://127.0.0.1 for local providers)")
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
/// parameter value is registered for log redaction. `curl` runs with `-q`
/// (never reads a user curlrc) and without proxy/CA overrides, so host
/// configuration cannot redirect or capture the exchange.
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
    let mut command = Command::new("curl");
    command.args([
        // Must be first: disables ~/.curlrc, which could otherwise inject
        // --trace-ascii/--output and capture the token request body.
        "-q",
        "-sS",
        "--globoff",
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
    ]);
    // Keep proxy and CA overrides out of the secret-bearing token exchange; a
    // user curlrc is already disabled by `-q`. Other variables are preserved
    // so test harnesses can still point curl at a fake executable.
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "CURL_CA_BUNDLE",
        "SSL_CERT_FILE",
    ] {
        command.env_remove(key);
    }
    let mut child = command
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
        bail!("the OAuth token request failed ({})", out.status);
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Parse a token-endpoint response (or an error body) into a [`TokenSet`].
pub fn parse_token_response(body: &str, now: i64) -> Result<TokenSet> {
    if json_str_field(body, "error").is_some() {
        // Provider-controlled error fields may echo client secrets or request
        // bodies. Never include either field in an error chain or log.
        bail!(
            "the provider rejected the OAuth request; inspect the provider configuration and try again"
        );
    }
    let access_token = json_str_field(body, "access_token")
        .filter(|v| !v.is_empty())
        .with_context(|| "the token response has no access_token")?;
    if access_token.chars().any(char::is_control) {
        bail!("the token response contains control characters — refusing it");
    }
    let refresh_token = json_str_field(body, "refresh_token").unwrap_or_default();
    let scopes = json_str_field(body, "scope").unwrap_or_default();
    let expires_at = match json_num_field(body, "expires_in") {
        Some(secs) if secs < 0 => bail!("the token response has a negative expires_in value"),
        Some(secs) => now
            .checked_add(secs)
            .context("the token response expires_in value is out of range")?,
        None => 0,
    };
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

/// Tokens to revoke at logout, with RFC 7009 type hints. The refresh token is
/// sent first so the authorization grant can invalidate related access tokens.
pub fn revocation_tokens(ts: &TokenSet) -> Vec<(&str, &str)> {
    let mut tokens = Vec::with_capacity(2);
    if !ts.refresh_token.is_empty() {
        tokens.push((ts.refresh_token.as_str(), "refresh_token"));
    }
    if !ts.access_token.is_empty() {
        tokens.push((ts.access_token.as_str(), "access_token"));
    }
    tokens
}

/// Best-effort RFC 7009 revocation (`logout`, when the provider publishes a
/// revocation endpoint; failures are not fatal — the local tokens go anyway).
pub fn revoke(
    provider: &crate::config::OauthProvider,
    url: &str,
    token: &str,
    token_type_hint: &str,
) -> Result<()> {
    let temp = crate::config::OauthProvider {
        token_url: url.to_string(),
        ..provider.clone()
    };
    token_request(
        &temp,
        &[
            ("token", token),
            ("token_type_hint", token_type_hint),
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
    let deadline = std::time::Instant::now()
        .checked_add(Duration::from_secs(wait_seconds))
        .context("OAuth wait timeout is out of range")?;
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
#[cfg(all(test, unix))]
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
        assert!(err.to_string().contains("provider rejected"), "{err}");
        assert!(!err.to_string().contains("bad_verification_code"), "{err}");
        let echoed = parse_token_response(
            r#"{"error":"client_secret_sentinel","error_description":"refresh_sentinel client_secret_sentinel"}"#,
            now,
        )
        .unwrap_err()
        .to_string();
        assert!(!echoed.contains("client_secret_sentinel"), "{echoed}");
        assert!(!echoed.contains("refresh_sentinel"), "{echoed}");

        // no access_token — refuse
        assert!(parse_token_response(r#"{"token_type":"bearer"}"#, now).is_err());
        // a control character in the token — refuse
        assert!(parse_token_response(r#"{"access_token":"a\nb"}"#, now).is_err());
        assert!(parse_token_response(r#"{"access_token":"at","expires_in":-1}"#, now).is_err());
        assert!(
            parse_token_response(
                r#"{"access_token":"at","expires_in":9223372036854775807}"#,
                now
            )
            .is_err()
        );

        // no expires_in → no known expiry (GitHub-style non-expiring tokens)
        let noexp = parse_token_response(r#"{"access_token":"at"}"#, now).unwrap();
        assert_eq!(noexp.expires_at, 0);
        assert!(!noexp.is_expired(now + 100_000));
    }

    #[test]
    #[cfg(unix)]
    fn token_store_roundtrip_is_0600() {
        let dir = StoreFixture::new();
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

    struct StoreFixture(std::path::PathBuf);

    impl StoreFixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let root =
                std::env::temp_dir().join(format!("vmcrate-oauth-{}-{serial}", std::process::id()));
            let builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt as _;
                let mut builder = builder;
                builder.mode(0o700);
                builder
            };
            builder
                .create(&root)
                .expect("create fresh synthetic OAuth directory");
            Self(root)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for StoreFixture {
        fn drop(&mut self) {
            for path in [
                "oauth/vm/provider.json",
                "oauth/sandbox-vm/testidp.json",
                "store-locks/oauth-766d-70726f7669646572.lock",
                "store-locks/oauth-73616e64626f782d766d-74657374696470.lock",
                "not-a-directory",
            ] {
                let _ = std::fs::remove_file(self.0.join(path));
            }
            for path in ["oauth/vm", "oauth/sandbox-vm", "oauth", "store-locks", ""] {
                let _ = std::fs::remove_dir(self.0.join(path));
            }
        }
    }

    fn token(access: &str) -> TokenSet {
        TokenSet {
            access_token: access.into(),
            refresh_token: "refresh".into(),
            scopes: "repo".into(),
            obtained_at: 100,
            expires_at: 200,
        }
    }

    #[test]
    #[cfg(unix)]
    fn refresh_claim_is_single_owner_and_stale_commit_cannot_replace_login() {
        let dir = StoreFixture::new();
        let state = State::new(dir.path());
        save(&state, "vm", "provider", &token("initial")).unwrap();
        let original = snapshot(&state, "vm", "provider").unwrap().unwrap();
        let claim = claim_refresh(&state, "vm", "provider", &original).unwrap();
        assert!(claim_refresh(&state, "vm", "provider", &original).is_err());
        complete_refresh(&state, "vm", "provider", &claim, &token("refreshed")).unwrap();
        let current = snapshot(&state, "vm", "provider").unwrap().unwrap();
        assert_eq!(current.revision, 1);
        assert_eq!(current.token.access_token, "refreshed");

        let stale_claim = claim_refresh(&state, "vm", "provider", &current).unwrap();
        save(&state, "vm", "provider", &token("replacement-login")).unwrap();
        assert!(complete_refresh(&state, "vm", "provider", &stale_claim, &token("stale")).is_err());
        fail_refresh(&state, "vm", "provider", &stale_claim).unwrap();
        assert_eq!(
            load(&state, "vm", "provider")
                .unwrap()
                .unwrap()
                .access_token,
            "replacement-login"
        );
    }

    #[test]
    #[cfg(unix)]
    fn logout_removes_claimed_same_authorization_but_keeps_new_login() {
        let dir = StoreFixture::new();
        let state = State::new(dir.path());
        save(&state, "vm", "provider", &token("initial")).unwrap();
        let original = snapshot(&state, "vm", "provider").unwrap().unwrap();
        let claim = claim_refresh(&state, "vm", "provider", &original).unwrap();
        assert!(remove_authorization(&state, "vm", "provider", &claim.authorization_id).unwrap());
        assert!(complete_refresh(&state, "vm", "provider", &claim, &token("late")).is_err());

        save(&state, "vm", "provider", &token("new-login")).unwrap();
        assert!(
            remove_authorization(&state, "vm", "provider", &original.authorization_id).is_err()
        );
        assert_eq!(
            load(&state, "vm", "provider")
                .unwrap()
                .unwrap()
                .access_token,
            "new-login"
        );
    }

    #[test]
    #[cfg(unix)]
    fn legacy_token_file_is_upgraded_under_store_lock() {
        let dir = StoreFixture::new();
        let state = State::new(dir.path());
        std::fs::create_dir_all(state.oauth_dir("vm")).unwrap();
        std::fs::write(
            state.oauth_file("vm", "provider"),
            token("legacy").to_json(),
        )
        .unwrap();
        let snapshot = snapshot(&state, "vm", "provider").unwrap().unwrap();
        assert!(!snapshot.authorization_id.is_empty());
        let stored = std::fs::read_to_string(state.oauth_file("vm", "provider")).unwrap();
        assert!(stored.contains("_vmcrate_store_version"));
        assert_eq!(
            load(&state, "vm", "provider")
                .unwrap()
                .unwrap()
                .access_token,
            "legacy"
        );
    }

    #[test]
    fn unsupported_or_partial_store_metadata_fails_closed() {
        for raw in [
            r#"{"access_token":"token","_vmcrate_store_version":2}"#,
            r#"{"access_token":"token","_vmcrate_store_version":1,"_vmcrate_revision":0}"#,
            r#"{"access_token":"token","_vmcrate_store_version":null}"#,
            r#"{"access_token":"token","_vmcrate_refresh_claim":"orphan"}"#,
            r#"{"access_token":"token","_vmcrate_unknown":true}"#,
            r#"{"access_token":"token","_vmcrate_store_version":1,"_vmcrate_authorization_id":"id","_vmcrate_revision":0,"_vmcrate_refresh_claim":null}"#,
            r#"{"access_token":"token","_vmcrate_store_version":1,"_vmcrate_authorization_id":"id","_vmcrate_revision":0,"_vmcrate_revision":1}"#,
        ] {
            assert_eq!(
                decode_snapshot(raw).unwrap_err().to_string(),
                INVALID_METADATA
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn refresh_revision_overflow_does_not_overwrite() {
        let dir = StoreFixture::new();
        let state = State::new(dir.path());
        std::fs::create_dir_all(state.oauth_dir("vm")).unwrap();
        let max = TokenSnapshot {
            token: token("before"),
            authorization_id: "known-id".into(),
            revision: i64::MAX as u64,
            refresh_claim: Some("claim-id".into()),
        };
        write_snapshot(&state, "vm", "provider", &max).unwrap();
        assert!(complete_refresh(&state, "vm", "provider", &max, &token("after")).is_err());
        assert_eq!(
            load(&state, "vm", "provider")
                .unwrap()
                .unwrap()
                .access_token,
            "before"
        );
    }

    #[test]
    fn legacy_snapshot_decode_is_portable_and_modern_envelope_roundtrips() {
        let legacy = decode_snapshot(&token("legacy").to_json()).unwrap();
        assert_eq!(legacy.token, token("legacy"));
        assert_eq!(legacy.authorization_id, "");
        assert_eq!(legacy.revision, 0);
        assert!(legacy.refresh_claim.is_none());

        let envelope = TokenSnapshot {
            authorization_id: "fixture-authorization".into(),
            refresh_claim: Some("fixture-claim".into()),
            revision: 3,
            ..legacy
        };
        assert_eq!(
            decode_snapshot(&encode_snapshot(&envelope)).unwrap(),
            envelope
        );
    }

    #[test]
    fn refresh_and_logout_decisions_accept_only_the_current_authorization() {
        let original = TokenSnapshot {
            token: token("original"),
            authorization_id: "one-login".into(),
            revision: 7,
            refresh_claim: None,
        };
        assert!(require_refresh_claimable(&original, &original).is_ok());
        let claimed = TokenSnapshot {
            refresh_claim: Some("one-claim".into()),
            ..original.clone()
        };
        assert!(
            require_refresh_claimable(&claimed, &original)
                .unwrap_err()
                .to_string()
                .contains("another refresh")
        );
        let committed = committed_refresh(claimed.clone(), &claimed, &token("updated")).unwrap();
        assert_eq!(committed.revision, 8);
        assert_eq!(committed.token, token("updated"));
        assert!(committed.refresh_claim.is_none());
        assert!(require_same_logout(&committed, &original.authorization_id).is_ok());
        let replacement = TokenSnapshot {
            authorization_id: "replacement-login".into(),
            ..claimed.clone()
        };
        assert!(
            require_same_logout(&replacement, &claimed.authorization_id)
                .unwrap_err()
                .to_string()
                .contains("newer login was kept")
        );
        assert!(
            committed_refresh(replacement, &claimed, &token("stale"))
                .unwrap_err()
                .to_string()
                .contains("stale response was discarded")
        );
        let max = TokenSnapshot {
            revision: i64::MAX as u64,
            ..claimed
        };
        assert_eq!(
            committed_refresh(max.clone(), &max, &token("ignored"))
                .unwrap_err()
                .to_string(),
            "OAuth token revision overflow"
        );
    }

    #[test]
    #[cfg(not(unix))]
    fn unsupported_store_is_typed_and_does_not_inspect_or_mutate_a_fixture() {
        fn assert_unsupported<T>(result: Result<T>) {
            let error = result.err().expect("private store must not be used");
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::Unsupported
            );
        }
        let dir = StoreFixture::new();
        let state = State::new(dir.path());
        std::fs::create_dir_all(state.oauth_dir("vm")).unwrap();
        let path = state.oauth_file("vm", "provider");
        let before = b"synthetic invalid bytes; not an OAuth secret";
        std::fs::write(&path, before).unwrap();
        let claim = TokenSnapshot {
            token: token("fixture"),
            authorization_id: "fake-id".into(),
            revision: 7,
            refresh_claim: Some("fake-claim".into()),
        };
        assert_unsupported(load(&state, "vm", "provider"));
        assert_unsupported(snapshot(&state, "vm", "provider"));
        assert_unsupported(save(&state, "vm", "provider", &claim.token));
        assert_unsupported(claim_refresh(&state, "vm", "provider", &claim));
        assert_unsupported(complete_refresh(
            &state,
            "vm",
            "provider",
            &claim,
            &claim.token,
        ));
        assert_unsupported(fail_refresh(&state, "vm", "provider", &claim));
        assert_unsupported(remove_authorization(
            &state,
            "vm",
            "provider",
            &claim.authorization_id,
        ));
        assert_unsupported(providers_for_checked(&state, "vm"));
        // Reading the provider directory of a regular-file root would be
        // NotADirectory, not Unsupported. Check the capability precedes I/O.
        let blocked = dir.path().join("not-a-directory");
        std::fs::write(&blocked, b"regular file").unwrap();
        assert_unsupported(providers_for_checked(&State::new(blocked.clone()), "vm"));
        assert_eq!(std::fs::read(blocked).unwrap(), b"regular file");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!state.dir.join("store-locks").exists());
    }

    #[test]
    fn logout_revokes_refresh_then_access_token_with_type_hints() {
        let ts = TokenSet {
            access_token: "secret-access".into(),
            refresh_token: "secret-refresh".into(),
            scopes: String::new(),
            obtained_at: 1,
            expires_at: 2,
        };
        assert_eq!(
            revocation_tokens(&ts),
            vec![
                ("secret-refresh", "refresh_token"),
                ("secret-access", "access_token")
            ]
        );
        let access_only = TokenSet {
            refresh_token: String::new(),
            ..ts
        };
        assert_eq!(
            revocation_tokens(&access_only),
            vec![("secret-access", "access_token")]
        );
    }

    #[test]
    fn endpoint_validation_fails_closed() {
        validate_endpoint_url("https://idp.test/token", "TOKEN_URL").unwrap();
        validate_endpoint_url("http://127.0.0.1:8642/token", "TOKEN_URL").unwrap();
        validate_endpoint_url("http://localhost:9/token", "TOKEN_URL").unwrap();
        validate_endpoint_url("http://[::1]:9/token", "TOKEN_URL").unwrap();
        for bad in [
            "http://idp.test/token",
            "http://localhost.attacker.test/token",
            "http://127.0.0.1.attacker.test/token",
            "https://user@idp.test/token",
            "https:///token",
            "https://idp.test:abc/token",
            "https://[not-ipv6]/token",
            "https://idp.test:9:10/token",
            "ftp://idp.test",
            "file:///etc/passwd",
            "",
            "https://idp.test/ token",
        ] {
            let error = validate_endpoint_url(bad, "TOKEN_URL").unwrap_err();
            assert!(error.to_string().contains("TOKEN_URL"), "{error}");
            if !bad.is_empty() {
                assert!(
                    !error.to_string().contains(bad),
                    "endpoint may contain credentials: {error}"
                );
            }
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
