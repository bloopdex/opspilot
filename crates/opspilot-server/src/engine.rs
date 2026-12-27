//! Background work of the control plane: waking agents that hold a poll, ending jobs that can no longer finish,
//! running HTTP/TCP checks, rolling metrics up and applying retention. Every loop is crash-only: its state is in the
//! database, so a restart continues where it stopped.

use crate::api::Shared;
use crate::store::{self, Audit, audit};
use rusqlite::params;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// Seconds without a heartbeat before an agent is shown as stale, then offline.
pub const STALE_SECS: i64 = 45;
pub const OFFLINE_SECS: i64 = 180;
/// A queued job not picked up within this time expires (the agent is offline; running it later would surprise).
pub const QUEUE_TTL_SECS: i64 = 600;
/// Extra time after a job's own timeout for the agent to report before the job is declared lost.
pub const RESULT_GRACE_SECS: i64 = 60;
pub const HEARTBEAT_SECS: u64 = 15;

/// Wakes the long-poll of an agent when a job is queued for it.
#[derive(Default)]
pub struct Dispatch {
    waiters: Mutex<HashMap<String, Arc<Notify>>>,
}

impl Dispatch {
    pub fn waiter(&self, agent_id: &str) -> Arc<Notify> {
        self.waiters
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(agent_id.to_string())
            .or_default()
            .clone()
    }
    pub fn wake(&self, agent_id: &str) {
        self.waiter(agent_id).notify_one();
    }
}

/// The agent's connectivity, derived from its record.
pub fn agent_status(
    enrolled: bool,
    revoked: bool,
    last_seen: Option<i64>,
    now: i64,
) -> &'static str {
    match (enrolled, revoked, last_seen) {
        (_, true, _) => "revoked",
        (false, _, _) => "not_enrolled",
        (true, _, None) => "enrolled",
        (true, _, Some(t)) if now - t < STALE_SECS => "online",
        (true, _, Some(t)) if now - t < OFFLINE_SECS => "stale",
        _ => "offline",
    }
}

/// Ends jobs that cannot finish: queued past their expiry (`expired`), dispatched past their deadline (`lost`).
/// Returns how many changed.
pub fn sweep_jobs(db: &rusqlite::Connection, now: i64) -> rusqlite::Result<usize> {
    let expired = db.execute(
        "UPDATE executions SET status = 'expired', finished_at = ?1,
             error = 'not picked up by the agent within ' || ?2 || ' s (agent offline?); nothing was executed'
         WHERE status = 'queued' AND expires_at <= ?1",
        params![now, QUEUE_TTL_SECS],
    )?;
    let lost = db.execute(
        "UPDATE executions SET status = 'lost', finished_at = ?1,
             error = 'the agent took the job but no result arrived before the deadline; the outcome is unknown — check the server'
         WHERE status = 'dispatched' AND deadline_at <= ?1",
        [now],
    )?;
    Ok(expired + lost)
}

pub async fn housekeeping(state: Shared) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut last_rollup = 0;
    loop {
        tick.tick().await;
        let now = store::now();
        let db = state.db();
        if let Err(e) = sweep_jobs(&db, now) {
            eprintln!("opspilot-server: job sweep: {e}");
        }
        if now - last_rollup >= 300 {
            last_rollup = now;
            if let Err(e) = rollup_and_retain(&db, now) {
                eprintln!("opspilot-server: metrics rollup: {e}");
            }
        }
    }
}

/// Averages completed 5-minute buckets of raw samples into `metrics_5m` (CPU keeps its maximum too), then applies
/// retention: raw 48 h, rollups 30 days, check results 30 days, expired sessions and enrollment tokens.
pub fn rollup_and_retain(db: &rusqlite::Connection, now: i64) -> rusqlite::Result<()> {
    let complete = now / 300 * 300;
    db.execute(
        "INSERT OR IGNORE INTO metrics_5m
         SELECT server_id, at / 300 * 300, avg(cpu), max(cpu), CAST(avg(mem_used) AS INTEGER), max(mem_total),
                CAST(avg(swap_used) AS INTEGER), max(swap_total), avg(load1), avg(net_rx), avg(net_tx),
                CAST(avg(disk_used) AS INTEGER), max(disk_total)
         FROM metrics WHERE at < ?1 AND at >= ?1 - 172800 GROUP BY server_id, at / 300",
        [complete],
    )?;
    db.execute("DELETE FROM metrics WHERE at < ?1", [now - 48 * 3600])?;
    db.execute("DELETE FROM metrics_5m WHERE at < ?1", [now - 30 * 86_400])?;
    db.execute(
        "DELETE FROM check_results WHERE at < ?1",
        [now - 30 * 86_400],
    )?;
    db.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now])?;
    db.execute(
        "DELETE FROM enrollment_tokens WHERE expires_at <= ?1 AND used_at IS NULL",
        [now - 86_400],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------- checks

#[derive(Debug, Clone)]
pub struct CheckSpec {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub expect_status: Option<i64>,
    pub body_contains: Option<String>,
    pub timeout_secs: u64,
    /// HTTPS only: down when the certificate expires within this many days (3.0).
    pub cert_warn_days: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct CheckOutcome {
    pub ok: bool,
    pub latency_ms: Option<i64>,
    pub status_code: Option<i64>,
    pub error: Option<String>,
    pub cert_expires_at: Option<i64>,
}

use opspilot_core::net::forbidden_addr;

/// host:port of a check target (`http(s)://host[:port]/…` or `host:port`).
pub fn target_host_port(kind: &str, target: &str) -> Option<(String, u16)> {
    let (rest, default) = if kind == "http" {
        let https = target.starts_with("https://");
        (target.split_once("://")?.1, if https { 443 } else { 80 })
    } else {
        (target, 0)
    };
    let hostport = rest.split(['/', '?', '#']).next()?;
    let hostport = hostport.rsplit_once('@').map_or(hostport, |(_, h)| h);
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let (h, after) = h.split_once(']')?;
        (
            h.to_string(),
            after.strip_prefix(':').map(str::parse).transpose().ok()?,
        )
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p.parse().ok()?)),
            None => (hostport.to_string(), None),
        }
    };
    let port = port.unwrap_or(default);
    (!host.is_empty() && port != 0).then_some((host, port))
}

fn resolve_allowed(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, String> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("{host} has no address"));
    }
    if addrs.iter().any(|a| forbidden_addr(a.ip())) {
        return Err(format!(
            "{host} resolves to a cloud metadata address; refused"
        ));
    }
    Ok(addrs)
}

/// Runs one check (blocking). The response body is read only to look for `body_contains`, then dropped.
pub fn run_check(c: &CheckSpec) -> CheckOutcome {
    let started = std::time::Instant::now();
    let timeout = Duration::from_secs(c.timeout_secs);
    let fail = |e: String, code: Option<i64>, ms: Option<i64>| CheckOutcome {
        ok: false,
        latency_ms: ms,
        status_code: code,
        error: Some(e),
        cert_expires_at: None,
    };
    let Some((host, port)) = target_host_port(&c.kind, &c.target) else {
        return fail("the target has no host and port".into(), None, None);
    };
    let addrs = match resolve_allowed(&host, port) {
        Ok(a) => a,
        Err(e) => return fail(e, None, None),
    };
    if c.kind == "tcp" {
        return match std::net::TcpStream::connect_timeout(&addrs[0], timeout) {
            Ok(_) => CheckOutcome {
                ok: true,
                latency_ms: Some(started.elapsed().as_millis() as i64),
                status_code: None,
                error: None,
                cert_expires_at: None,
            },
            Err(e) => fail(format!("connect to {}: {e}", addrs[0]), None, None),
        };
    }
    // The guarded client checks the addresses it connects to again (DNS rebinding after resolve_allowed).
    let agent = opspilot_core::net::check_client(
        timeout,
        &format!("opspilot-check/{}", opspilot_core::VERSION),
    );
    match agent.get(&c.target).call() {
        Ok(mut res) => {
            let ms = started.elapsed().as_millis() as i64;
            let code = res.status().as_u16() as i64;
            let status_ok = match c.expect_status {
                Some(e) => code == e,
                None => (200..400).contains(&code),
            };
            if !status_ok {
                let want = c
                    .expect_status
                    .map_or("2xx or 3xx".to_string(), |e| e.to_string());
                return fail(
                    format!("status {code}, expected {want}"),
                    Some(code),
                    Some(ms),
                );
            }
            if let Some(needle) = &c.body_contains {
                let body = res
                    .body_mut()
                    .with_config()
                    .limit(1024 * 1024)
                    .read_to_string()
                    .unwrap_or_default();
                if !body.contains(needle.as_str()) {
                    return fail(
                        "the response does not contain the expected text".into(),
                        Some(code),
                        Some(ms),
                    );
                }
            }
            let mut out = CheckOutcome {
                ok: true,
                latency_ms: Some(ms),
                status_code: Some(code),
                error: None,
                cert_expires_at: None,
            };
            if let Some(warn) = c
                .cert_warn_days
                .filter(|_| c.target.starts_with("https://"))
            {
                match crate::tlscert::leaf_not_after(
                    addrs[0],
                    &host,
                    timeout,
                    crate::tlscert::webpki(),
                ) {
                    Ok(at) => {
                        out.cert_expires_at = Some(at);
                        let days = (at - store::now()).div_euclid(86_400);
                        if days < warn {
                            out.ok = false;
                            out.error = Some(if days < 0 {
                                "the certificate has expired".into()
                            } else {
                                format!("the certificate expires in {days} day(s)")
                            });
                        }
                    }
                    Err(e) => return fail(e, Some(code), Some(ms)),
                }
            }
            out
        }
        Err(e) => fail(e.to_string(), None, None),
    }
}

/// Stores an outcome and moves the check's status: down after 2 consecutive failures (one blip is not an outage),
/// up after one success.
pub fn record_check(
    db: &rusqlite::Connection,
    c: &CheckSpec,
    o: &CheckOutcome,
    now: i64,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO check_results (check_id, at, ok, latency_ms, status_code, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![c.id, now, o.ok, o.latency_ms, o.status_code, o.error],
    )?;
    let (prev, fails): (String, i64) = db.query_row(
        "SELECT status, consecutive_failures FROM checks WHERE id = ?1",
        [c.id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let fails = if o.ok { 0 } else { fails + 1 };
    let status = if o.ok {
        "up"
    } else if fails >= 2 || prev == "down" {
        "down"
    } else {
        prev.as_str()
    };
    db.execute(
        "UPDATE checks SET status = ?1, status_since = CASE WHEN status = ?1 THEN status_since ELSE ?2 END,
             last_checked = ?2, last_latency_ms = ?3, last_error = ?4, consecutive_failures = ?5,
             cert_expires_at = coalesce(?7, cert_expires_at) WHERE id = ?6",
        params![status, now, o.latency_ms, o.error, fails, c.id, o.cert_expires_at],
    )?;
    if status != prev && prev != "unknown" {
        audit(
            db,
            Audit {
                actor: None,
                action: "check_status",
                target: Some(format!("check {}", c.name)),
                outcome: status,
                ip: None,
                detail: o.error.clone(),
            },
        );
    }
    Ok(())
}

pub async fn checker(state: Shared) {
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let running = Arc::new(Mutex::new(std::collections::HashSet::<i64>::new()));
    loop {
        tick.tick().await;
        let now = store::now();
        let due: Vec<CheckSpec> = {
            let db = state.db();
            let Ok(mut st) = db.prepare_cached(
                "SELECT id, name, kind, target, expect_status, body_contains, timeout_secs, cert_warn_days FROM checks
                 WHERE enabled = 1 AND (last_checked IS NULL OR last_checked + interval_secs <= ?1)",
            ) else {
                continue;
            };
            st.query_map([now], |r| {
                Ok(CheckSpec {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    kind: r.get(2)?,
                    target: r.get(3)?,
                    expect_status: r.get(4)?,
                    body_contains: r.get(5)?,
                    timeout_secs: r.get::<_, i64>(6)? as u64,
                    cert_warn_days: r.get(7)?,
                })
            })
            .and_then(|rows| rows.collect())
            .unwrap_or_default()
        };
        for c in due {
            if !running
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(c.id)
            {
                continue;
            }
            let (state, running) = (state.clone(), running.clone());
            tokio::task::spawn_blocking(move || {
                let o = run_check(&c);
                if let Err(e) = record_check(&state.db(), &c, &o, store::now()) {
                    eprintln!("opspilot-server: check {}: {e}", c.name);
                }
                running
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&c.id);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_from_heartbeats() {
        assert_eq!(agent_status(false, false, None, 100), "not_enrolled");
        assert_eq!(agent_status(true, false, None, 100), "enrolled");
        assert_eq!(agent_status(true, false, Some(90), 100), "online");
        assert_eq!(
            agent_status(true, false, Some(100 - STALE_SECS), 100),
            "stale"
        );
        assert_eq!(
            agent_status(true, false, Some(100 - OFFLINE_SECS), 100),
            "offline"
        );
        assert_eq!(agent_status(true, true, Some(100), 100), "revoked");
    }

    #[test]
    fn targets_and_metadata_addresses() {
        assert_eq!(
            target_host_port("http", "https://a.example/x"),
            Some(("a.example".into(), 443))
        );
        assert_eq!(
            target_host_port("http", "http://a:8080?q"),
            Some(("a".into(), 8080))
        );
        assert_eq!(
            target_host_port("http", "http://u:p@a/"),
            Some(("a".into(), 80))
        );
        assert_eq!(
            target_host_port("http", "http://[::1]:81/"),
            Some(("::1".into(), 81))
        );
        assert_eq!(
            target_host_port("tcp", "db:5432"),
            Some(("db".into(), 5432))
        );
        assert_eq!(target_host_port("tcp", "db"), None);
        assert!(forbidden_addr("169.254.169.254".parse().unwrap()));
        assert!(forbidden_addr("fd00:ec2::254".parse().unwrap()));
        assert!(forbidden_addr("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!forbidden_addr("10.0.0.1".parse().unwrap()));
        let o = run_check(&CheckSpec {
            id: 1,
            name: "meta".into(),
            kind: "http".into(),
            target: "http://169.254.169.254/latest/meta-data/".into(),
            expect_status: None,
            body_contains: None,
            timeout_secs: 2,
            cert_warn_days: None,
        });
        assert!(!o.ok && o.error.unwrap().contains("metadata"));
    }

    /// Real sockets: a TCP check against a listener succeeds, and fails once it is gone; an HTTP check sees the
    /// status and the body text.
    #[test]
    fn checks_against_real_listeners() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let spec = |kind: &str, target: String, body: Option<&str>| CheckSpec {
            id: 1,
            name: "t".into(),
            kind: kind.into(),
            target,
            expect_status: None,
            body_contains: body.map(String::from),
            timeout_secs: 3,
            cert_warn_days: None,
        };
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(run_check(&spec("tcp", tcp.local_addr().unwrap().to_string(), None)).ok);
        let t = std::thread::spawn(move || {
            for reply in [
                "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nhealthy",
                "HTTP/1.1 503 x\r\ncontent-length: 0\r\n\r\n",
            ] {
                let (mut c, _) = l.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = c.read(&mut buf).unwrap();
                c.write_all(reply.as_bytes()).unwrap();
            }
        });
        let ok = run_check(&spec(
            "http",
            format!("http://127.0.0.1:{port}/h"),
            Some("healthy"),
        ));
        assert!(ok.ok && ok.status_code == Some(200), "{ok:?}");
        let down = run_check(&spec("http", format!("http://127.0.0.1:{port}/h"), None));
        assert!(!down.ok && down.status_code == Some(503), "{down:?}");
        t.join().unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert!(!run_check(&spec("tcp", format!("127.0.0.1:{free}"), None)).ok);
    }

    #[test]
    fn check_status_needs_two_failures() {
        let dir = tempfile::tempdir().unwrap();
        let db = store::open(&dir.path().join("s.db")).unwrap();
        db.execute(
            "INSERT INTO checks (id, name, kind, target, interval_secs, timeout_secs, created_at) VALUES (1, 'c', 'tcp', 'a:1', 30, 5, 0)",
            [],
        )
        .unwrap();
        let c = CheckSpec {
            id: 1,
            name: "c".into(),
            kind: "tcp".into(),
            target: "a:1".into(),
            expect_status: None,
            body_contains: None,
            timeout_secs: 5,
            cert_warn_days: None,
        };
        let ok = CheckOutcome {
            ok: true,
            latency_ms: Some(1),
            ..Default::default()
        };
        let bad = CheckOutcome {
            error: Some("x".into()),
            ..Default::default()
        };
        let status = |db: &rusqlite::Connection| -> String {
            db.query_row("SELECT status FROM checks WHERE id = 1", [], |r| r.get(0))
                .unwrap()
        };
        record_check(&db, &c, &ok, 1).unwrap();
        assert_eq!(status(&db), "up");
        record_check(&db, &c, &bad, 2).unwrap();
        assert_eq!(status(&db), "up", "one failure is a blip");
        record_check(&db, &c, &bad, 3).unwrap();
        assert_eq!(status(&db), "down");
        record_check(&db, &c, &ok, 4).unwrap();
        assert_eq!(status(&db), "up");
    }
}
