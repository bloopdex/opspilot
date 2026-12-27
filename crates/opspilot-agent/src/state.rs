//! The agent's local state directory: its identity (agent id, control-plane URL and pinned signing key), its private
//! key, the ledger of executed job ids (at-most-once execution) and the result spool (results survive restarts and
//! network failures until the control plane acknowledges them).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub agent_id: String,
    pub url: String,
    pub server_id: i64,
    pub server_name: String,
    /// The control plane's job-signing public key, base64, pinned at enrollment.
    pub control_plane_key: String,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

pub struct StateDir {
    pub root: PathBuf,
}

/// Creates a file readable only by its owner (Unix); replaces it atomically.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

impl StateDir {
    pub fn open(root: &Path) -> std::io::Result<StateDir> {
        std::fs::create_dir_all(root.join("spool"))?;
        // A warning, not a refusal: an account that does not own the directory cannot change it (its owner did).
        if let Err(e) = opspilot_core::restrict_dir(root) {
            eprintln!(
                "opspilot-agent: warning: {e}; the agent key in it may be readable by other local users"
            );
        }
        Ok(StateDir {
            root: root.to_path_buf(),
        })
    }

    pub fn identity(&self) -> Result<Identity, String> {
        let p = self.root.join("identity.json");
        let t = std::fs::read_to_string(&p)
            .map_err(|e| format!("cannot read {} ({e}); enroll this agent first", p.display()))?;
        serde_json::from_str(&t).map_err(|e| format!("{}: {e}", p.display()))
    }

    pub fn save_identity(&self, id: &Identity, pkcs8: &[u8]) -> std::io::Result<()> {
        write_private(&self.root.join("agent.key"), pkcs8)?;
        write_private(
            &self.root.join("identity.json"),
            &serde_json::to_vec_pretty(id).expect("serializes"),
        )
    }

    /// A new key written before a rotation request, until the control plane confirms it.
    pub fn pending_key(&self) -> Option<(opspilot_core::sign::Signer, PathBuf)> {
        let p = self.root.join("agent.key.new");
        let b = std::fs::read(&p).ok()?;
        opspilot_core::sign::Signer::from_pkcs8(&b)
            .ok()
            .map(|k| (k, p))
    }

    pub fn write_pending_key(&self, pkcs8: &[u8]) -> std::io::Result<()> {
        let p = self.root.join("agent.key.new");
        let _ = std::fs::remove_file(&p);
        write_private(&p, pkcs8)
    }

    /// The confirmed new key replaces the old one.
    pub fn promote_pending_key(&self) -> std::io::Result<()> {
        std::fs::rename(self.root.join("agent.key.new"), self.root.join("agent.key"))
    }

    pub fn key(&self) -> Result<opspilot_core::sign::Signer, String> {
        let p = self.root.join("agent.key");
        let b = std::fs::read(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
        opspilot_core::sign::Signer::from_pkcs8(&b).map_err(|e| format!("{}: {e}", p.display()))
    }
}

/// Job ids already accepted, with the time they were accepted. Appended and fsynced *before* a job runs, so a crash
/// mid-job never leads to a second run.
pub struct Ledger {
    path: PathBuf,
    seen: HashMap<String, i64>,
}

/// Entries older than this are forgotten (jobs expire within minutes; a week is a wide margin).
const LEDGER_KEEP_SECS: i64 = 7 * 86_400;

impl Ledger {
    pub fn open(dir: &StateDir, now: i64) -> std::io::Result<Ledger> {
        let path = dir.root.join("executed.log");
        let mut seen = HashMap::new();
        if let Ok(t) = std::fs::read_to_string(&path) {
            for line in t.lines() {
                if let Some((at, id)) = line.split_once(' ')
                    && let Ok(at) = at.parse::<i64>()
                    && now - at < LEDGER_KEEP_SECS
                {
                    seen.insert(id.to_string(), at);
                }
            }
        }
        let l = Ledger { path, seen };
        l.compact()?;
        Ok(l)
    }

    fn compact(&self) -> std::io::Result<()> {
        let mut out = String::new();
        for (id, at) in &self.seen {
            out.push_str(&format!("{at} {id}\n"));
        }
        write_private(&self.path, out.as_bytes())
    }

    pub fn contains(&self, id: &str) -> bool {
        self.seen.contains_key(id)
    }

    /// Records a job id durably. False if it was already recorded.
    pub fn record(&mut self, id: &str, now: i64) -> std::io::Result<bool> {
        if self.seen.contains_key(id) {
            return Ok(false);
        }
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.path)?;
        f.write_all(format!("{now} {id}\n").as_bytes())?;
        f.sync_all()?;
        self.seen.insert(id.to_string(), now);
        Ok(true)
    }
}

pub fn spool_put(dir: &StateDir, r: &opspilot_core::protocol::JobResult) -> std::io::Result<()> {
    write_private(
        &dir.root.join("spool").join(format!("{}.json", r.job_id)),
        &serde_json::to_vec(r).expect("serializes"),
    )
}

pub fn spool_list(dir: &StateDir) -> Vec<(PathBuf, opspilot_core::protocol::JobResult)> {
    let Ok(rd) = std::fs::read_dir(dir.root.join("spool")) else {
        return vec![];
    };
    rd.filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .filter_map(|p| {
            let r = std::fs::read(&p)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())?;
            Some((p, r))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_survives_restart_and_forgets_old_entries() {
        let dir = tempfile::tempdir().unwrap();
        let sd = StateDir::open(dir.path()).unwrap();
        let mut l = Ledger::open(&sd, 1_000_000).unwrap();
        assert!(l.record("job_a", 1_000_000).unwrap());
        assert!(!l.record("job_a", 1_000_001).unwrap(), "a job id runs once");
        let l2 = Ledger::open(&sd, 1_000_100).unwrap();
        assert!(l2.contains("job_a"), "the ledger survives a restart");
        let l3 = Ledger::open(&sd, 1_000_000 + LEDGER_KEEP_SECS + 1).unwrap();
        assert!(!l3.contains("job_a"));
    }

    #[test]
    fn spool_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let sd = StateDir::open(dir.path()).unwrap();
        let r = opspilot_core::protocol::JobResult {
            job_id: "job_x".into(),
            status: opspilot_core::protocol::ResultStatus::Succeeded,
            exit_code: Some(0),
            stdout: "hi".into(),
            stderr: String::new(),
            data: serde_json::Value::Null,
            error: None,
            started_at: 1,
            finished_at: 2,
            truncated: false,
        };
        spool_put(&sd, &r).unwrap();
        let l = spool_list(&sd);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].1, r);
    }
}
