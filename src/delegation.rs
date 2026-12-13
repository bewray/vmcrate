//! Host-side delegation leases and immutable idempotency journal.
#![allow(dead_code)]
use crate::delegation_policy::{DelegationPolicy, DelegationRequest, EffectiveSpec, unix_now};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lease {
    pub micro_id: String,
    pub owner_run_id: String,
    pub guest_socket_path: String,
    pub expiry_unix: u64,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalRecord {
    idempotency_key: String,
    request_hash: String,
    run_id: String,
    timestamp_unix: u64,
    lease: Lease,
}
#[derive(Clone)]
pub struct DelegationJournal {
    path: Option<PathBuf>,
    records: Arc<Mutex<BTreeMap<String, JournalRecord>>>,
}
impl DelegationJournal {
    pub fn memory() -> Self {
        Self {
            path: None,
            records: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
    pub fn open(path: PathBuf) -> Result<Self> {
        let records = match fs::read_to_string(&path) {
            Ok(s) => serde_json::from_str(&s).context("invalid delegation journal")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path: Some(path),
            records: Arc::new(Mutex::new(records)),
        })
    }
    fn persist(&self, records: &BTreeMap<String, JournalRecord>) -> Result<()> {
        if let Some(path) = &self.path {
            let bytes = serde_json::to_vec(records)?;
            crate::fsx::write_bytes_atomic(path, &bytes, 0o600)?;
        }
        Ok(())
    }
    pub fn issue(
        &self,
        policy: &DelegationPolicy,
        req: &DelegationRequest,
    ) -> Result<(EffectiveSpec, Lease)> {
        // Replays match on the request core (image, command, CPU, and memory).
        // The owner is deliberately excluded: the first recorded lease and its
        // owner remain authoritative for this idempotency key.
        let spec = policy.validate_request(req)?;
        let canonical =
            serde_json::to_vec(&(&spec.image_digest, &spec.cmd, spec.cpu, spec.memory_mb))?;
        let hash = format!("sha256:{:x}", Sha256::digest(canonical));
        let mut records = self
            .records
            .lock()
            .map_err(|_| anyhow!("delegation journal lock poisoned"))?;
        if let Some(record) = records.get(&req.idempotency_key) {
            if record.request_hash != hash {
                bail!("idempotency key reused with a different request");
            }
            return Ok((spec, record.lease.clone()));
        }
        if records.len() >= policy.max_concurrent_micro as usize {
            bail!("delegation concurrency limit reached");
        }
        let now = unix_now()?;
        let expiry = now
            .checked_add(policy.wall_clock_budget_secs)
            .ok_or_else(|| anyhow!("delegation expiry overflow"))?;
        let lease = Lease {
            micro_id: format!("micro-{}", req.idempotency_key),
            owner_run_id: req.owner_run_id.clone(),
            guest_socket_path: format!(
                "delegation/{}/{}.sock",
                req.owner_run_id, req.idempotency_key
            ),
            expiry_unix: expiry,
            capabilities: Vec::new(),
            revoked: false,
        };
        let record = JournalRecord {
            idempotency_key: req.idempotency_key.clone(),
            request_hash: hash,
            run_id: req.owner_run_id.clone(),
            timestamp_unix: now,
            lease: lease.clone(),
        };
        records.insert(req.idempotency_key.clone(), record);
        if let Err(e) = self.persist(&records) {
            records.remove(&req.idempotency_key);
            return Err(e).context("cannot persist delegation journal");
        }
        Ok((spec, lease))
    }
    pub fn revoke(&self, key: &str) -> Result<Option<Lease>> {
        let mut records = self
            .records
            .lock()
            .map_err(|_| anyhow!("delegation journal lock poisoned"))?;
        let Some(record) = records.get(key) else {
            return Ok(None);
        };
        if record.lease.revoked {
            return Ok(Some(record.lease.clone()));
        }
        let prior = record.lease.clone();
        records
            .get_mut(key)
            .expect("record was checked")
            .lease
            .revoked = true;
        if let Err(e) = self.persist(&records) {
            records.get_mut(key).expect("record was checked").lease = prior;
            return Err(e);
        }
        Ok(records.get(key).map(|r| r.lease.clone()))
    }
}
pub struct DelegationReaper {
    pub poll_interval: Duration,
}

/// Injected lifecycle seam used by command wiring and shim tests. Production
/// callers adapt this to the existing micro backend stop operation.
pub trait DelegatedMicroStopper {
    fn stop_micro(&self, micro_id: &str) -> Result<()>;
}

impl<F> DelegatedMicroStopper for F
where
    F: Fn(&str) -> Result<()>,
{
    fn stop_micro(&self, micro_id: &str) -> Result<()> {
        self(micro_id)
    }
}

impl DelegationReaper {
    pub fn reap_with_provider<P: DelegatedMicroStopper>(
        &self,
        leases: &mut [Lease],
        now: u64,
        provider: &P,
    ) -> Result<Vec<String>> {
        self.reap(leases, now, |id| provider.stop_micro(id))
    }
}

impl DelegationReaper {
    pub fn reap<F>(&self, leases: &mut [Lease], now: u64, mut stop: F) -> Result<Vec<String>>
    where
        F: FnMut(&str) -> Result<()>,
    {
        let _bounded_interval = self.poll_interval.min(Duration::from_secs(60));
        let mut stopped = Vec::new();
        for lease in leases
            .iter_mut()
            .filter(|l| !l.revoked && l.expiry_unix <= now)
        {
            stop(&lease.micro_id)?;
            lease.revoked = true;
            stopped.push(lease.micro_id.clone());
        }
        Ok(stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation_policy::DelegationPolicy;

    fn policy() -> DelegationPolicy {
        DelegationPolicy::from_toml(
            r#"
max_concurrent_micro = 2
max_cpu = 4
max_memory_mb = 2048
wall_clock_budget_secs = 60
image_allowlist = ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
"#,
        )
        .unwrap()
    }
    fn req(key: &str) -> DelegationRequest {
        DelegationRequest {
            idempotency_key: key.into(),
            image_digest: format!("sha256:{}", "a".repeat(64)),
            cmd: vec!["echo".into(), "ok".into()],
            cpu: 2,
            memory_mb: 512,
            owner_run_id: "run-1".into(),
        }
    }
    #[test]
    fn policy_validation_matrix() {
        let p = policy();
        assert!(p.validate_request(&req("key-1")).is_ok());
        let mut r = req("key-1");
        r.image_digest = "latest".into();
        assert!(p.validate_request(&r).is_err());
        r = req("key-1");
        r.cpu = 5;
        assert!(p.validate_request(&r).is_err());
        r = req("key-1");
        r.memory_mb = 2049;
        assert!(p.validate_request(&r).is_err());
        r = req("key-1");
        r.cmd.clear();
        assert!(p.validate_request(&r).is_err());
    }
    #[test]
    fn journal_is_immutable_and_idempotent() {
        let journal = DelegationJournal::memory();
        let p = policy();
        let (_, first) = journal.issue(&p, &req("key-1")).unwrap();
        let mut replay = req("key-1");
        replay.owner_run_id = "run-2".into();
        let (_, same) = journal.issue(&p, &replay).unwrap();
        assert_eq!(first, same);
        assert_eq!(same.owner_run_id, "run-1");
        let (_, other) = journal.issue(&p, &req("key-2")).unwrap();
        assert_ne!(first.micro_id, other.micro_id);
        let mut altered = req("key-1");
        altered.cpu = 3;
        assert!(
            journal
                .issue(&p, &altered)
                .unwrap_err()
                .to_string()
                .contains("idempotency key reused with a different request")
        );
        assert!(journal.revoke("key-1").unwrap().unwrap().revoked);
    }
    #[test]
    fn reaper_stops_expired_leases() {
        let mut leases = vec![Lease {
            micro_id: "micro-1".into(),
            owner_run_id: "run-1".into(),
            guest_socket_path: "unused".into(),
            expiry_unix: 10,
            capabilities: vec![],
            revoked: false,
        }];
        let mut stopped = Vec::new();
        let result = DelegationReaper {
            poll_interval: Duration::from_secs(1),
        }
        .reap(&mut leases, 10, |id| {
            stopped.push(id.to_owned());
            Ok(())
        })
        .unwrap();
        assert_eq!(result, vec!["micro-1"]);
        assert_eq!(stopped, result);
        assert!(leases[0].revoked);
    }
}
