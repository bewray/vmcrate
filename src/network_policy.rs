//! Host-authoritative, expiring network grants for the isolated guest bridge.
//!
//! This module is deliberately independent of the guest firewall: the guest
//! network is expected to be dropped by the host runtime. Grants are checked
//! immediately before every host-side connection.

#![allow(dead_code)] // the module is also compiled directly by its integration tests.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_GRANT_TTL: Duration = Duration::from_secs(24 * 60 * 60);
static ACTIVE_DNS_WORKERS: AtomicUsize = AtomicUsize::new(0);
const MAX_DNS_WORKERS: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkGrant {
    pub id: String,
    pub hostname: String,
    pub port: u16,
    pub created_unix: u64,
    pub expires_unix: u64,
}

/// Host-authoritative mapping `(host_pattern, port, path_prefix, method) ->
/// secret_ref` for the provider route. The guest can never nominate a
/// binding: the host selects it by the request destination, mirroring the
/// host-authoritative `NetworkGrant` design. Bindings live in the same
/// schema-1 policy JSON under the optional `secret_bindings` array; absent
/// means none.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretBinding {
    /// Exact canonical hostname (no wildcards, no IP literals — the
    /// `canonical_hostname` rules of network grants).
    pub host_pattern: String,
    /// Exact destination port (bindings are destination-precise like grants).
    pub port: u16,
    /// Forward-path prefix the destination URL path must start with (`/`-rooted).
    pub path_prefix: String,
    /// HTTP method, uppercase ASCII (compared case-insensitively at match time).
    pub method: String,
    /// Opaque reference for `crate::secret_provider` (`env:NAME`,
    /// `file:/abs/path`, `keychain:id`); resolved per request so rotation
    /// applies without a restart.
    pub secret_ref: String,
}

fn valid_secret_ref(raw: &str) -> bool {
    // Inline mirror of `SecretRef::parse`'s structural rules so policy
    // validation stays self-contained; full parsing happens again at resolve
    // time and fails closed there.
    matches!(
        raw.split_once(':'),
        Some((scheme, value))
            if matches!(scheme, "env" | "file" | "keychain")
                && !value.is_empty()
                && raw.len() <= 1024
    )
}

fn valid_binding(binding: &SecretBinding) -> bool {
    // Path prefixes accept RFC 3986 pchar plus '/', so the comparison stays
    // byte-exact and cannot smuggle whitespace, controls, or query markers.
    const PATH_BYTES: &[u8] = b"/-_.~[]@!$&'()*+,;=:";
    !binding.path_prefix.is_empty()
        && binding.path_prefix.len() <= 256
        && binding.path_prefix.starts_with('/')
        && binding
            .path_prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || PATH_BYTES.contains(&b))
        && !binding.method.is_empty()
        && binding.method.len() <= 16
        && binding.method.bytes().all(|b| b.is_ascii_uppercase())
        && binding.port != 0
        && valid_secret_ref(&binding.secret_ref)
        && canonical_hostname(&binding.host_pattern).is_ok_and(|host| host == binding.host_pattern)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PolicyFile {
    schema: u32,
    grants: BTreeMap<String, NetworkGrant>,
    /// Optional provider-route secret bindings; absent (or empty) = none.
    #[serde(default)]
    secret_bindings: Vec<SecretBinding>,
}

#[derive(Clone)]
pub struct PolicyState {
    path: Option<PathBuf>,
    inner: Arc<Mutex<PolicyFile>>,
}

impl PolicyState {
    #[allow(dead_code)] // used by the runtime control plane
    pub fn memory() -> Self {
        Self {
            path: None,
            inner: Arc::new(Mutex::new(PolicyFile {
                schema: 1,
                grants: BTreeMap::new(),
                secret_bindings: Vec::new(),
            })),
        }
    }

    pub fn open(path: PathBuf) -> Result<Self> {
        let file = match fs::read(&path) {
            Ok(bytes) => {
                let p: PolicyFile =
                    serde_json::from_slice(&bytes).context("invalid network policy store")?;
                if p.schema != 1 {
                    bail!("unsupported network policy store schema");
                }
                for (id, grant) in &p.grants {
                    if id != &grant.id || !valid_grant(grant) {
                        bail!("invalid network grant in policy store");
                    }
                }
                for binding in &p.secret_bindings {
                    if !valid_binding(binding) {
                        bail!("invalid secret binding in policy store");
                    }
                }
                p
            }
            Err(e) if e.kind() == ErrorKind::NotFound => PolicyFile {
                schema: 1,
                grants: BTreeMap::new(),
                secret_bindings: Vec::new(),
            },
            Err(e) => return Err(e).context("cannot read network policy store"),
        };
        Ok(Self {
            path: Some(path),
            inner: Arc::new(Mutex::new(file)),
        })
    }

    pub fn grant(
        &self,
        id: String,
        hostname: &str,
        port: u16,
        ttl: Duration,
    ) -> Result<NetworkGrant> {
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!("grant ID must be 1–64 ASCII letters, digits, '-' or '_' characters");
        }
        if ttl.is_zero() || ttl > MAX_GRANT_TTL {
            bail!("network grant TTL must be between 1 second and 24 hours");
        }
        let host = canonical_hostname(hostname)?;
        if port == 0 {
            bail!("network grant port must be nonzero");
        }
        let now = unix_now()?;
        let grant = NetworkGrant {
            id: id.clone(),
            hostname: host,
            port,
            created_unix: now,
            expires_unix: now
                .checked_add(ttl.as_secs())
                .ok_or_else(|| anyhow!("grant expiry overflow"))?,
        };
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow!("network policy lock poisoned"))?;
        state.grants.insert(id.clone(), grant.clone());
        if let Err(error) = self.persist(&state) {
            state.grants.remove(&id);
            return Err(error);
        }
        Ok(grant)
    }

    /// Remove and return IDs; the caller must close every active stream using
    /// these grants before accepting additional stream data.
    pub fn revoke(&self, id: &str) -> Result<Option<NetworkGrant>> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow!("network policy lock poisoned"))?;
        let removed = state.grants.remove(id);
        if let Err(error) = self.persist(&state) {
            if let Some(grant) = removed.clone() {
                state.grants.insert(id.to_string(), grant);
            }
            return Err(error);
        }
        Ok(removed)
    }

    #[allow(dead_code)] // used by the runtime control plane
    pub fn revoke_expired(&self) -> Result<Vec<String>> {
        let now = unix_now()?;
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow!("network policy lock poisoned"))?;
        let expired: Vec<_> = state
            .grants
            .iter()
            .filter(|(_, g)| g.expires_unix <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &expired {
            state.grants.remove(id);
        }
        self.persist(&state)?;
        Ok(expired)
    }

    /// Remove and return every grant — the C3 wall-clock expiry teardown
    /// revokes all egress at once before the owned VM is stopped. The caller
    /// must push the emptied policy to any live bridge and close the active
    /// streams that used these grants.
    pub fn revoke_all(&self) -> Result<Vec<NetworkGrant>> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| anyhow!("network policy lock poisoned"))?;
        let removed: Vec<NetworkGrant> = state.grants.values().cloned().collect();
        state.grants.clear();
        if let Err(error) = self.persist(&state) {
            for grant in &removed {
                state.grants.insert(grant.id.clone(), grant.clone());
            }
            return Err(error);
        }
        Ok(removed)
    }

    pub fn authorize(&self, grant_id: &str, host: &str, port: u16) -> Result<NetworkGrant> {
        let subject = format!("{host}:{port}");
        let result = self.authorize_quiet(grant_id, host, port);
        match &result {
            Ok(_) => crate::logging::event(
                "egress",
                &subject,
                &[("decision", "granted"), ("grant_id", grant_id)],
            ),
            Err(error) => crate::logging::event(
                "egress",
                &subject,
                &[("decision", "denied"), ("reason", &format!("{error:#}"))],
            ),
        }
        result
    }

    /// Same check as [`authorize`] without emitting an event. The broker's
    /// 10 ms liveness re-check must not flood the event stream.
    pub fn authorize_quiet(&self, grant_id: &str, host: &str, port: u16) -> Result<NetworkGrant> {
        let host = canonical_hostname(host)?;
        let state = self
            .inner
            .lock()
            .map_err(|_| anyhow!("network policy lock poisoned"))?;
        let grant = state
            .grants
            .get(grant_id)
            .ok_or_else(|| anyhow!("network destination is not granted"))?;
        if grant.expires_unix <= unix_now()? {
            bail!("network grant expired");
        }
        if grant.hostname != host || grant.port != port {
            bail!("network destination does not match grant");
        }
        Ok(grant.clone())
    }

    /// Select a host-side grant by destination; the guest cannot choose a
    /// grant identity. Multiple exact grants for a destination are equivalent
    /// for authorization and the soonest expiry is used.
    pub fn authorize_destination(&self, host: &str, port: u16) -> Result<NetworkGrant> {
        let subject = format!("{host}:{port}");
        let result = (|| -> Result<NetworkGrant> {
            let host = canonical_hostname(host)?;
            let state = self
                .inner
                .lock()
                .map_err(|_| anyhow!("network policy lock poisoned"))?;
            let now = unix_now()?;
            state
                .grants
                .values()
                .filter(|g| g.hostname == host && g.port == port && g.expires_unix > now)
                .min_by_key(|g| g.expires_unix)
                .cloned()
                .ok_or_else(|| anyhow!("network destination is not granted"))
        })();
        match &result {
            Ok(_) => crate::logging::event("egress", &subject, &[("decision", "granted")]),
            Err(error) => crate::logging::event(
                "egress",
                &subject,
                &[("decision", "denied"), ("reason", &format!("{error:#}"))],
            ),
        }
        result
    }

    /// Select the host-side secret binding for a request destination. The
    /// caller (broker) derives host/port/path from its own fixed provider
    /// route; the guest can never nominate a binding. Returns the first
    /// matching binding in policy order; non-canonical hosts never match.
    #[allow(dead_code)] // consumed by the broker provider route
    pub fn secret_binding_for(
        &self,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
    ) -> Option<SecretBinding> {
        let Ok(host) = canonical_hostname(host) else {
            return None;
        };
        let state = self
            .inner
            .lock()
            .map_err(|_| anyhow!("network policy lock poisoned"))
            .ok()?;
        state
            .secret_bindings
            .iter()
            .find(|binding| {
                binding.host_pattern == host
                    && binding.port == port
                    && binding.method.eq_ignore_ascii_case(method)
                    && path.starts_with(&binding.path_prefix)
            })
            .cloned()
    }

    /// Resolve only after a grant lookup, on a capped worker, then recheck that
    /// the same grant is still current before returning pinned addresses.
    pub fn resolve_granted_with<F>(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
        resolver: F,
    ) -> Result<(NetworkGrant, Vec<SocketAddr>)>
    where
        F: FnOnce(String, u16) -> Result<Vec<SocketAddr>> + Send + 'static,
    {
        let initial = self.authorize_destination(host, port)?;
        let host = initial.hostname.clone();
        let addrs = bounded_worker(timeout, move || resolver(host, port))?;
        if addrs.is_empty() || addrs.iter().any(|addr| !is_public_ip(addr.ip())) {
            bail!("DNS returned a prohibited or empty address set");
        }
        let current = self.authorize(&initial.id, &initial.hostname, port)?;
        if current.expires_unix != initial.expires_unix {
            bail!("network grant changed during DNS resolution");
        }
        Ok((current, addrs))
    }

    fn persist(&self, file: &PolicyFile) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            let metadata = fs::symlink_metadata(parent)?;
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || !private_mode_ok(&metadata)
            {
                bail!(
                    "network policy parent directory must be a real private directory (mode 0700)"
                );
            }
        }
        let bytes = serde_json::to_vec_pretty(file)?;
        crate::fsx::write_bytes_atomic(path, &bytes, 0o600)
    }
}

/// Unix mode-bit check for the policy store's parent directory. On Windows the
/// atomic 0600 write below fails closed in `fsx::windows` before persisted
/// grants are ever stored, so the missing POSIX bits cannot degrade the store.
#[cfg(unix)]
fn private_mode_ok(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn private_mode_ok(_metadata: &fs::Metadata) -> bool {
    true
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before Unix epoch")?
        .as_secs())
}

pub fn canonical_hostname(value: &str) -> Result<String> {
    if value.is_empty()
        || value.len() > 253
        || !value.is_ascii()
        || value.ends_with('.')
        || value.contains('*')
    {
        bail!("hostname must be an exact ASCII DNS name");
    }
    let host = value.to_ascii_lowercase();
    if host.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        bail!("hostname is not a valid exact DNS name");
    }
    if host.parse::<IpAddr>().is_ok() {
        bail!("IP literals are not accepted as network grants");
    }
    Ok(host)
}

pub fn resolve_public(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let host = canonical_hostname(host)?;
    let addrs = (host.as_str(), port)
        .to_socket_addrs()
        .context("DNS lookup failed")?;
    let mut public = Vec::new();
    for addr in addrs {
        if !is_public_ip(addr.ip()) {
            bail!("DNS resolved to a prohibited address");
        }
        if !public.contains(&addr) {
            public.push(addr);
        }
    }
    if public.is_empty() {
        bail!("DNS returned no addresses");
    }
    Ok(public)
}

/// Resolve on a capped worker and return within the caller's deadline. A
/// timed-out system resolver may finish later; its worker slot stays occupied
/// until it does, so repeated stalls fail closed instead of spawning threads.
pub fn resolve_public_bounded(host: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>> {
    let host = canonical_hostname(host)?;
    bounded_worker(timeout, move || resolve_public(&host, port))
}

fn bounded_worker<T, F>(timeout: Duration, work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    loop {
        let active = ACTIVE_DNS_WORKERS.load(Ordering::Acquire);
        if active >= MAX_DNS_WORKERS {
            bail!("DNS worker capacity is exhausted");
        }
        if ACTIVE_DNS_WORKERS
            .compare_exchange_weak(active, active + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break;
        }
    }
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = work();
        ACTIVE_DNS_WORKERS.fetch_sub(1, Ordering::AcqRel);
        let _ = tx.send(result);
    });
    rx.recv_timeout(timeout)
        .map_err(|_| anyhow!("DNS lookup exceeded its deadline"))?
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => public_v4(ip),
        IpAddr::V6(ip) => public_v6(ip),
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || a == 0
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113))
}

fn public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let s = ip.segments();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xff00) == 0xff00
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x2001 && s[1] == 0x0000))
}

fn valid_grant(grant: &NetworkGrant) -> bool {
    grant.port != 0
        && canonical_hostname(&grant.hostname).is_ok_and(|h| h == grant.hostname)
        && grant.created_unix < grant.expires_unix
        && grant.expires_unix.saturating_sub(grant.created_unix) <= MAX_GRANT_TTL.as_secs()
}
