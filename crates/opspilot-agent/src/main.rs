//! `opspilot-agent`: enrolls with a control plane, sends a heartbeat with host metrics and service states, holds a
//! long-poll for jobs, and executes each signed job after checking it against the local policy file (ADR-004…006).

mod client;
mod collect;
mod exec;
mod state;

use clap::{Parser, Subcommand};
use opspilot_core::policy::AgentPolicy;
use opspilot_core::protocol::{
    EnrollRequest, Heartbeat, HeartbeatResponse, JobResult, MAX_SKEW_SECS, PollResponse,
    ResultStatus, RotateRequest, RotateResponse, SignedJob,
};
use opspilot_core::sign;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn default_policy() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()))
            .join("OpsPilot\\agent.toml")
    } else {
        PathBuf::from("/etc/opspilot/agent.toml")
    }
}

fn default_state() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into()))
            .join("OpsPilot\\agent")
    } else {
        PathBuf::from("/var/lib/opspilot")
    }
}

#[derive(Parser)]
#[command(
    name = "opspilot-agent",
    version,
    about = "OpsPilot agent: host health and policy-checked actions"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Enroll this host with a control plane using a one-time enrollment token from the dashboard.
    Enroll {
        /// The control plane URL, for example https://ops.example.com
        #[arg(long)]
        url: String,
        /// The enrollment token (ope_…), valid 15 minutes, single use.
        #[arg(long, env = "OPSPILOT_ENROLL_TOKEN", hide_env_values = true)]
        token: String,
        /// Trust only this CA (PEM) for the control plane's certificate.
        #[arg(long)]
        ca_file: Option<PathBuf>,
        #[arg(long, env = "OPSPILOT_POLICY", default_value_os_t = default_policy())]
        policy: PathBuf,
        #[arg(long, env = "OPSPILOT_STATE_DIR", default_value_os_t = default_state())]
        state_dir: PathBuf,
    },
    /// Run the agent (as a service).
    Run {
        #[arg(long, env = "OPSPILOT_POLICY", default_value_os_t = default_policy())]
        policy: PathBuf,
        #[arg(long, env = "OPSPILOT_STATE_DIR", default_value_os_t = default_state())]
        state_dir: PathBuf,
    },
    /// Validate a policy file and print what this host would allow.
    CheckPolicy {
        #[arg(long, env = "OPSPILOT_POLICY", default_value_os_t = default_policy())]
        policy: PathBuf,
    },
}

fn load_policy(p: &Path) -> Result<AgentPolicy, String> {
    let text = std::fs::read_to_string(p)
        .map_err(|e| format!("cannot read the policy file {}: {e}", p.display()))?;
    AgentPolicy::parse(&text).map_err(|e| format!("{}: {e}", p.display()))
}

fn main() -> ExitCode {
    let res = match Cli::parse().command {
        Command::CheckPolicy { policy } => load_policy(&policy).map(|p| {
            println!(
                "{}",
                serde_json::to_string_pretty(&p.capabilities()).expect("serializes")
            );
        }),
        Command::Enroll {
            url,
            token,
            ca_file,
            policy,
            state_dir,
        } => enroll(&url, &token, ca_file, &policy, &state_dir),
        Command::Run { policy, state_dir } => return run(&policy, &state_dir),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("opspilot-agent: {e}");
            ExitCode::from(2)
        }
    }
}

/// Whether the URL's host (parsed, not searched for) is this machine.
fn is_loopback_url(url: &str) -> bool {
    url.parse::<ureq::http::Uri>().is_ok_and(|u| {
        u.host().is_some_and(|h| {
            h.eq_ignore_ascii_case("localhost")
                || h.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
    })
}

fn enroll(
    url: &str,
    token: &str,
    ca_file: Option<PathBuf>,
    policy: &Path,
    state_dir: &Path,
) -> Result<(), String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(
            "--url must start with https:// (or http:// for a control plane on this machine)"
                .into(),
        );
    }
    if url.starts_with("http://") && !is_loopback_url(url) {
        return Err(
            "plain http:// is accepted only for a control plane on this machine; use https://"
                .into(),
        );
    }
    load_policy(policy)?;
    let dir = state::StateDir::open(state_dir)
        .map_err(|e| format!("cannot create {}: {e}", state_dir.display()))?;
    let http = client::http_agent(ca_file.as_deref(), Duration::from_secs(30))?;
    let (key, pkcs8) = sign::Signer::generate();
    let res = client::enroll(
        &http,
        url,
        &EnrollRequest {
            token: token.trim().to_string(),
            public_key: sign::b64(&key.public_key()),
            host: collect::host_info(),
        },
    )
    .map_err(|e| format!("enrollment failed: {e}"))?;
    if sign::unb64(&res.control_plane_key).is_none_or(|k| k.len() != 32) {
        return Err("the control plane returned an invalid signing key".into());
    }
    let id = state::Identity {
        agent_id: res.agent_id.clone(),
        url: url.trim_end_matches('/').to_string(),
        server_id: res.server_id,
        server_name: res.server_name.clone(),
        control_plane_key: res.control_plane_key,
        ca_file,
    };
    dir.save_identity(&id, &pkcs8)
        .map_err(|e| format!("cannot save the identity: {e}"))?;
    println!(
        "enrolled as server {:?} (agent {}); start the service: systemctl enable --now opspilot-agent",
        res.server_name, res.agent_id
    );
    Ok(())
}

/// Checks a job before anything runs: signed by the pinned control-plane key, addressed to this agent, not expired,
/// not issued in the future. (Replay is checked against the ledger by the caller.)
pub fn verify_job(sj: &SignedJob, agent_id: &str, cp_key: &[u8], now: i64) -> Result<(), String> {
    valid_job_id(&sj.job.id)?;
    if !sign::verify(cp_key, &sign::job_message(&sj.job), &sj.signature) {
        return Err(
            "the job signature does not verify against the pinned control-plane key".into(),
        );
    }
    if sj.job.agent_id != agent_id {
        return Err(format!(
            "the job is addressed to {}, not this agent",
            sj.job.agent_id
        ));
    }
    if now > sj.job.expires_at.saturating_add(MAX_SKEW_SECS) {
        return Err("the job expired before it arrived".into());
    }
    if sj.job.issued_at > now.saturating_add(MAX_SKEW_SECS) {
        return Err("the job was issued in the future (clock skew?)".into());
    }
    Ok(())
}

/// Job ids name files in the spool and lines in the ledger: only the control plane's own format is accepted.
fn valid_job_id(id: &str) -> Result<(), String> {
    match id.strip_prefix("job_") {
        Some(h)
            if h.len() == 32
                && h.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
        {
            Ok(())
        }
        _ => Err(format!(
            "malformed job id {:?}",
            id.chars().take(80).collect::<String>()
        )),
    }
}

impl Agent {
    /// Key rotation requested by an administrator: a new key is written aside, sent signed with the current key,
    /// and used only once the control plane has stored it.
    fn rotate_key(&self) {
        let (new, pkcs8) = sign::Signer::generate();
        if let Err(e) = self.dir.write_pending_key(&pkcs8) {
            eprintln!("opspilot-agent: key rotation: cannot write the new key: {e}");
            return;
        }
        let req = RotateRequest {
            public_key: sign::b64(&new.public_key()),
        };
        match self
            .client
            .post::<_, RotateResponse>("/agent/v1/rotate", &req)
        {
            Ok(_) => match self.dir.promote_pending_key() {
                Ok(()) => {
                    self.client.set_key(new);
                    eprintln!("opspilot-agent: key rotated");
                }
                Err(e) => eprintln!(
                    "opspilot-agent: key rotation: the control plane has the new key, but it cannot replace agent.key ({e}); it is used after a restart"
                ),
            },
            // Refused: the control plane still has the old key. Otherwise it may have stored the new one before the
            // answer was lost, so the new key is kept and tried when the old one stops working.
            Err(e) if e.is_refusal() => {
                let _ = std::fs::remove_file(self.dir.root.join("agent.key.new"));
                eprintln!("opspilot-agent: key rotation refused: {e}");
            }
            Err(e) => eprintln!("opspilot-agent: key rotation not confirmed ({e}); it is retried"),
        }
    }

    /// At start, and when the current key is refused: a new key left from an interrupted rotation is used if the
    /// control plane has it, dropped if the control plane refuses it, and kept for later if there is no answer.
    fn finish_rotation(&self) {
        let Some((new, path)) = self.dir.pending_key() else {
            return;
        };
        let public_key = sign::b64(&new.public_key());
        let old = self.client.set_key(new);
        match self
            .client
            .post::<_, RotateResponse>("/agent/v1/rotate", &RotateRequest { public_key })
        {
            Ok(_) => {
                if let Err(e) = self.dir.promote_pending_key() {
                    eprintln!(
                        "opspilot-agent: cannot replace agent.key with the confirmed new key: {e}"
                    );
                }
                eprintln!("opspilot-agent: an interrupted key rotation was completed");
            }
            Err(e) => {
                self.client.set_key(old);
                // Only a refused signature proves the control plane does not hold the new key. Any other answer
                // (a skewed clock at boot, a proxy error) leaves it in doubt, so the key is kept for the next try.
                if e.code == "bad_signature" {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
}

struct Agent {
    client: client::Client,
    dir: state::StateDir,
    identity: state::Identity,
    cp_key: Vec<u8>,
    policy_path: PathBuf,
    policy: RwLock<Arc<AgentPolicy>>,
    policy_mtime: Mutex<Option<std::time::SystemTime>>,
    ledger: Mutex<state::Ledger>,
    stop: AtomicBool,
    busy: AtomicUsize,
}

const MAX_CONCURRENT_JOBS: usize = 4;

impl Agent {
    /// Reloads the policy when the file changed; a broken edit keeps the last good policy and is reported.
    fn reload_policy(&self) {
        let mtime = std::fs::metadata(&self.policy_path)
            .and_then(|m| m.modified())
            .ok();
        let mut last = self.policy_mtime.lock().unwrap_or_else(|p| p.into_inner());
        if mtime == *last {
            return;
        }
        *last = mtime;
        match load_policy(&self.policy_path) {
            Ok(p) => {
                *self.policy.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(p);
                eprintln!(
                    "opspilot-agent: policy loaded from {}",
                    self.policy_path.display()
                );
            }
            Err(e) => {
                eprintln!("opspilot-agent: policy NOT reloaded, keeping the previous one: {e}")
            }
        }
    }

    fn policy(&self) -> Arc<AgentPolicy> {
        self.policy
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn fatal(&self, e: &client::Failure) {
        eprintln!("opspilot-agent: stopping: {e}");
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Sends spooled results; each is deleted once the control plane has it (or never knew the job).
    fn flush_spool(&self) {
        for (path, r) in state::spool_list(&self.dir) {
            match self
                .client
                .post::<_, serde_json::Value>("/agent/v1/result", &r)
            {
                Ok(_) => {
                    let _ = std::fs::remove_file(&path);
                }
                Err(e) if e.status == 404 => {
                    let _ = std::fs::remove_file(&path);
                }
                Err(e) if e.is_fatal() => return self.fatal(&e),
                Err(e) => {
                    eprintln!(
                        "opspilot-agent: result for {} not delivered yet: {e}",
                        r.job_id
                    );
                    return;
                }
            }
        }
    }

    fn handle(self: &Arc<Self>, sj: SignedJob) {
        let now = now();
        if let Err(e) = valid_job_id(&sj.job.id) {
            // Nothing can be reported for an id that cannot name a spool file.
            eprintln!("opspilot-agent: dropping a job: {e}");
            return;
        }
        let verified = verify_job(&sj, &self.identity.agent_id, &self.cp_key, now);
        if verified.is_ok() {
            // Only a verified job takes a ledger entry; it is fsynced before the job starts (at most once).
            let mut ledger = self.ledger.lock().unwrap_or_else(|p| p.into_inner());
            if ledger.contains(&sj.job.id) {
                eprintln!(
                    "opspilot-agent: job {} was already accepted once; ignoring the repeat",
                    sj.job.id
                );
                return;
            }
            if let Err(e) = ledger.record(&sj.job.id, now) {
                eprintln!(
                    "opspilot-agent: cannot record job {} in the ledger ({e}); not running it",
                    sj.job.id
                );
                return;
            }
        }
        let result = match verified {
            Err(why) => JobResult {
                job_id: sj.job.id.clone(),
                status: ResultStatus::Rejected,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                data: serde_json::Value::Null,
                error: Some(why),
                started_at: now,
                finished_at: now,
                truncated: false,
            },
            Ok(()) => {
                eprintln!(
                    "opspilot-agent: running {} ({})",
                    sj.job.id,
                    opspilot_core::actions::describe(&sj.job.action, &sj.job.params)
                );
                exec::execute(&self.policy(), &sj.job)
            }
        };
        eprintln!(
            "opspilot-agent: {} {}",
            result.job_id,
            result.status.as_str()
        );
        if let Err(e) = state::spool_put(&self.dir, &result) {
            eprintln!(
                "opspilot-agent: cannot spool the result of {}: {e}",
                result.job_id
            );
        }
        self.flush_spool();
    }
}

fn run(policy_path: &Path, state_dir: &Path) -> ExitCode {
    let fail = |m: String| {
        eprintln!("opspilot-agent: {m}");
        ExitCode::from(2)
    };
    let policy = match load_policy(policy_path) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };
    let dir = match state::StateDir::open(state_dir) {
        Ok(d) => d,
        Err(e) => return fail(format!("cannot open {}: {e}", state_dir.display())),
    };
    let (identity, key) = match (dir.identity(), dir.key()) {
        (Ok(i), Ok(k)) => (i, k),
        (Err(e), _) | (_, Err(e)) => return fail(e),
    };
    let Some(cp_key) = sign::unb64(&identity.control_plane_key) else {
        return fail("identity.json holds an invalid control-plane key".into());
    };
    let http = match client::http_agent(identity.ca_file.as_deref(), Duration::from_secs(40)) {
        Ok(h) => h,
        Err(e) => return fail(e),
    };
    let ledger = match state::Ledger::open(&dir, now()) {
        Ok(l) => l,
        Err(e) => return fail(format!("cannot open the job ledger: {e}")),
    };
    let agent = Arc::new(Agent {
        client: client::Client::new(http, &identity.url, &identity.agent_id, key),
        policy_mtime: Mutex::new(
            std::fs::metadata(policy_path)
                .and_then(|m| m.modified())
                .ok(),
        ),
        policy: RwLock::new(Arc::new(policy)),
        policy_path: policy_path.to_path_buf(),
        dir,
        identity,
        cp_key,
        ledger: Mutex::new(ledger),
        stop: AtomicBool::new(false),
        busy: AtomicUsize::new(0),
    });
    eprintln!(
        "opspilot-agent {} for server {:?} ({}), control plane {}",
        opspilot_core::VERSION,
        agent.identity.server_name,
        agent.identity.agent_id,
        agent.identity.url
    );
    agent.flush_spool();

    agent.finish_rotation();
    let hb = agent.clone();
    std::thread::spawn(move || {
        let mut sampler = collect::Sampler::new();
        let mut every = 15u64;
        while !hb.stop.load(Ordering::SeqCst) {
            hb.reload_policy();
            let policy = hb.policy();
            let beat = Heartbeat {
                host: collect::host_info(),
                metrics: sampler.sample(),
                capabilities: policy.capabilities(),
                services: exec::services(&policy),
            };
            match hb
                .client
                .post::<_, HeartbeatResponse>("/agent/v1/heartbeat", &beat)
            {
                Ok(r) => {
                    every = r.heartbeat_secs.clamp(5, 300);
                    if r.rotate_key {
                        hb.rotate_key();
                    }
                }
                Err(e) if e.is_fatal() => hb.fatal(&e),
                Err(e) if e.code == "bad_signature" && hb.dir.pending_key().is_some() => {
                    eprintln!(
                        "opspilot-agent: the current key was refused; trying the key of an unconfirmed rotation"
                    );
                    hb.finish_rotation();
                }
                Err(e) => eprintln!("opspilot-agent: heartbeat failed: {e}"),
            }
            std::thread::sleep(Duration::from_secs(every));
        }
    });

    let mut backoff = 1u64;
    while !agent.stop.load(Ordering::SeqCst) {
        if agent.busy.load(Ordering::SeqCst) >= MAX_CONCURRENT_JOBS {
            std::thread::sleep(Duration::from_millis(200));
            continue;
        }
        match agent
            .client
            .post::<_, PollResponse>("/agent/v1/poll", &serde_json::json!({}))
        {
            Ok(PollResponse { job: Some(sj) }) => {
                backoff = 1;
                let a = agent.clone();
                a.busy.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    // Released on drop, so a panicking job does not hold a slot forever.
                    struct Slot(Arc<Agent>);
                    impl Drop for Slot {
                        fn drop(&mut self) {
                            self.0.busy.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    let slot = Slot(a);
                    slot.0.handle(sj);
                });
            }
            Ok(PollResponse { job: None }) => {
                backoff = 1;
                agent.flush_spool();
            }
            Err(e) if e.is_fatal() => agent.fatal(&e),
            Err(e) => {
                eprintln!("opspilot-agent: poll failed ({e}); retrying in {backoff} s");
                std::thread::sleep(Duration::from_secs(backoff));
                backoff = (backoff * 2).min(30);
            }
        }
    }
    // Exit code 3: revoked or unknown — the service unit does not restart on it.
    ExitCode::from(3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opspilot_core::protocol::Job;

    #[test]
    fn jobs_are_verified_before_anything_runs() {
        let (cp, _) = sign::Signer::generate();
        let job = Job {
            id: format!("job_{}", "0123456789abcdef".repeat(2)),
            agent_id: "agt_me".into(),
            action: "system.info".into(),
            params: Default::default(),
            issued_at: 1000,
            expires_at: 1120,
            timeout_secs: 10,
        };
        let sj = SignedJob {
            signature: cp.sign(&sign::job_message(&job)),
            job: job.clone(),
        };
        let k = cp.public_key();
        assert!(verify_job(&sj, "agt_me", &k, 1010).is_ok());
        assert!(
            verify_job(&sj, "agt_other", &k, 1010)
                .unwrap_err()
                .contains("addressed")
        );
        assert!(
            verify_job(&sj, "agt_me", &k, 1120 + MAX_SKEW_SECS + 1)
                .unwrap_err()
                .contains("expired")
        );
        assert!(
            verify_job(&sj, "agt_me", &k, 1000 - MAX_SKEW_SECS - 1)
                .unwrap_err()
                .contains("future")
        );
        let (rogue, _) = sign::Signer::generate();
        let forged = SignedJob {
            signature: rogue.sign(&sign::job_message(&job)),
            job: job.clone(),
        };
        assert!(
            verify_job(&forged, "agt_me", &k, 1010)
                .unwrap_err()
                .contains("signature")
        );
        let mut tampered = sj.clone();
        tampered.job.action = "service.restart".into();
        assert!(verify_job(&tampered, "agt_me", &k, 1010).is_err());
    }

    #[test]
    fn job_ids_cannot_name_other_files() {
        assert!(valid_job_id(&format!("job_{}", "ab".repeat(16))).is_ok());
        for bad in [
            "../identity",
            "job_../../x",
            "job_1",
            &format!("job_{}\n1 job_x", "ab".repeat(16)),
            &format!("job_{}", "AB".repeat(16)),
        ] {
            assert!(valid_job_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn plain_http_only_for_this_machine() {
        for ok in [
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://[::1]:9/x",
        ] {
            assert!(is_loopback_url(ok), "{ok}");
        }
        for bad in [
            "http://evil.example/?x=://localhost",
            "http://127.0.0.1.evil.example",
            "http://10.0.0.1",
        ] {
            assert!(!is_loopback_url(bad), "{bad}");
        }
    }
}
