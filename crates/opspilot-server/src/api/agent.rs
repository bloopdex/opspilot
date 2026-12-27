//! Agent protocol v1 endpoints (`/agent/v1`, docs/agent-architecture.md). Enrollment is authenticated by a one-time
//! token; every other request by the agent's Ed25519 signature, a fresh timestamp and an unused nonce (ADR-005).

use super::{ApiError, ApiResult, ClientIp, Shared};
use crate::engine::{HEARTBEAT_SECS, RESULT_GRACE_SECS};
use crate::store::{self, Audit, audit};
use crate::{controls, crypto};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, OriginalUri, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::routing::post;
use axum::{Json, Router};
use opspilot_core::protocol::{
    self, EnrollRequest, EnrollResponse, Heartbeat, HeartbeatResponse, Job, JobResult,
    MAX_OUTPUT_BYTES, MAX_SKEW_SECS, PollResponse, RotateRequest, RotateResponse, SignedJob,
};
use opspilot_core::sign;
use rusqlite::{OptionalExtension, params};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use std::time::Duration;

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/enroll", post(enroll))
        .route("/heartbeat", post(heartbeat))
        .route("/poll", post(poll))
        .route("/result", post(result))
        .route("/rotate", post(rotate))
        .layer(DefaultBodyLimit::max(1024 * 1024))
}

/// How long a poll is held when there is no work.
const POLL_HOLD_SECS: u64 = if cfg!(test) { 1 } else { 25 };
/// A signed job must be started by the agent within this time of being handed out.
const JOB_START_WINDOW_SECS: i64 = 120;

fn unauthorized(code: &'static str, m: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, code, m)
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request(format!("invalid request body: {e}")))
}

fn check_protocol(p: u32) -> ApiResult<()> {
    if (protocol::MIN_PROTOCOL..=protocol::PROTOCOL).contains(&p) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::UPGRADE_REQUIRED,
            "protocol_unsupported",
            format!(
                "agent protocol {p} is not supported by this control plane ({}–{}); install a matching agent",
                protocol::MIN_PROTOCOL,
                protocol::PROTOCOL
            ),
        ))
    }
}

/// The authenticated agent of a request.
pub struct AgentCtx {
    pub agent_id: String,
    pub server_id: i64,
    pub server_name: String,
}

/// Verifies a signed agent request: known, unrevoked agent; timestamp within ±300 s; valid signature over method,
/// path, time, nonce and body hash; nonce unused within the window. The nonce is recorded only after the signature
/// verifies, so unauthenticated requests cannot fill the nonce table.
pub fn verify_agent(
    s: &Shared,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> ApiResult<AgentCtx> {
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    let (agent_id, time, nonce, sig) = (
        h(protocol::H_AGENT),
        h(protocol::H_TIME),
        h(protocol::H_NONCE),
        h(protocol::H_SIGNATURE),
    );
    if agent_id.is_empty() || sig.is_empty() {
        return Err(unauthorized(
            "unauthenticated",
            "agent requests must be signed",
        ));
    }
    let time: i64 = time
        .parse()
        .map_err(|_| unauthorized("unauthenticated", "missing or invalid x-opspilot-time"))?;
    let now = store::now();
    // abs_diff: an attacker-chosen time (e.g. i64::MIN) must not overflow before the signature is checked.
    if now.abs_diff(time) > MAX_SKEW_SECS as u64 {
        return Err(unauthorized(
            "clock_skew",
            format!(
                "the agent's clock differs from the control plane's by {} s (limit {MAX_SKEW_SECS} s); fix NTP on the host",
                now.abs_diff(time)
            ),
        ));
    }
    if !(16..=64).contains(&nonce.len()) || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(unauthorized(
            "unauthenticated",
            "missing or invalid x-opspilot-nonce",
        ));
    }
    let row = s
        .db()
        .query_row(
            "SELECT id, name, agent_key, revoked_at FROM servers WHERE agent_id = ?1",
            [agent_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((server_id, server_name, key, revoked)) = row else {
        return Err(unauthorized(
            "unknown_agent",
            "unknown agent; enroll it again",
        ));
    };
    if revoked.is_some() {
        return Err(unauthorized(
            "agent_revoked",
            "this agent was revoked; enroll it again",
        ));
    }
    let path = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
    let msg = sign::request_message(method.as_str(), path, time, nonce, body);
    if !sign::verify(&key, &msg, sig) {
        return Err(unauthorized(
            "bad_signature",
            "the request signature does not verify",
        ));
    }
    let mut seen = s.nonces.lock().unwrap_or_else(|p| p.into_inner());
    if seen.len() > 100_000 {
        seen.retain(|_, t| now - *t <= 2 * MAX_SKEW_SECS);
    }
    if seen
        .insert((agent_id.to_string(), nonce.to_string()), now)
        .is_some()
    {
        return Err(unauthorized(
            "replay",
            "this request was already received (nonce reused)",
        ));
    }
    Ok(AgentCtx {
        agent_id: agent_id.to_string(),
        server_id,
        server_name,
    })
}

async fn enroll(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    body: Bytes,
) -> ApiResult<Json<EnrollResponse>> {
    if !s.allow("enroll", &ip, 20, 300) {
        return Err(ApiError::rate_limited());
    }
    let r: EnrollRequest = parse(&body)?;
    check_protocol(r.host.protocol)?;
    let key = sign::unb64(&r.public_key)
        .filter(|k| k.len() == 32)
        .ok_or_else(|| {
            ApiError::bad_request("public_key must be a base64 Ed25519 public key (32 bytes)")
        })?;
    let th = crypto::token_hash(r.token.trim());
    let now = store::now();
    let agent_id = format!("agt_{}", opspilot_core::hex(&crypto::random_bytes::<16>()));
    let clip = |v: &str| v.chars().take(200).collect::<String>();
    let mut db = s.db();
    let tx = db.transaction()?;
    let server = tx
        .query_row(
            "SELECT t.server_id, s.name, s.agent_id FROM enrollment_tokens t JOIN servers s ON s.id = t.server_id
             WHERE t.token_hash = ?1 AND t.used_at IS NULL AND t.expires_at > ?2",
            params![th, now],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)),
        )
        .optional()?;
    let Some((server_id, server_name, old_agent)) = server else {
        drop(tx);
        audit(
            &db,
            Audit {
                actor: None,
                action: "agent_enroll",
                target: None,
                outcome: "denied",
                ip: Some(&ip),
                detail: Some("unknown, used or expired enrollment token".into()),
            },
        );
        return Err(unauthorized(
            "invalid_enrollment_token",
            "the enrollment token is unknown, already used or expired; create a new one in the dashboard",
        ));
    };
    tx.execute(
        "UPDATE enrollment_tokens SET used_at = ?1 WHERE token_hash = ?2",
        params![now, th],
    )?;
    tx.execute(
        "UPDATE servers SET agent_id = ?1, agent_key = ?2, enrolled_at = ?3, revoked_at = NULL, last_seen = NULL, rotate_requested_at = NULL,
             hostname = ?4, os = ?5, kernel = ?6, arch = ?7, agent_version = ?8, protocol = ?9, updated_at = ?3
         WHERE id = ?10",
        params![
            agent_id,
            key,
            now,
            clip(&r.host.hostname),
            clip(&r.host.os),
            clip(&r.host.kernel),
            clip(&r.host.arch),
            clip(&r.host.agent_version),
            r.host.protocol,
            server_id
        ],
    )?;
    if let Some(old) = &old_agent {
        tx.execute(
            "UPDATE executions SET status = 'cancelled', finished_at = ?1, error = 'the server was re-enrolled with a new agent'
             WHERE agent_id = ?2 AND status = 'queued'",
            params![now, old],
        )?;
    }
    tx.commit()?;
    audit(
        &db,
        Audit {
            actor: None,
            action: "agent_enroll",
            target: Some(format!("server {server_name}")),
            outcome: "ok",
            ip: Some(&ip),
            detail: Some(format!(
                "agent {agent_id} on host {} ({}){}",
                clip(&r.host.hostname),
                clip(&r.host.agent_version),
                if old_agent.is_some() {
                    "; replaced the previous agent key"
                } else {
                    ""
                }
            )),
        },
    );
    Ok(Json(EnrollResponse {
        agent_id,
        server_id,
        server_name,
        control_plane_key: sign::b64(&s.signer.public_key()),
        heartbeat_secs: HEARTBEAT_SECS,
    }))
}

async fn heartbeat(
    State(s): State<Shared>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<HeartbeatResponse>> {
    let a = verify_agent(&s, &method, &uri, &headers, &body)?;
    let hb: Heartbeat = parse(&body)?;
    check_protocol(hb.host.protocol)?;
    let now = store::now();
    let m = &hb.metrics;
    // Each mount counted once (bind mounts repeat devices; the agent already de-duplicates by mount point).
    let (disk_used, disk_total) = m.disks.iter().take(64).fold((0u64, 0u64), |(u, t), d| {
        (u.saturating_add(d.used), t.saturating_add(d.total))
    });
    let clip = |v: &str| v.chars().take(200).collect::<String>();
    let db = s.db();
    db.execute(
        "UPDATE servers SET last_seen = ?1, hostname = ?2, os = ?3, kernel = ?4, arch = ?5, agent_version = ?6,
             protocol = ?7, capabilities = ?8, services = ?9, last_metrics = ?10 WHERE id = ?11",
        params![
            now,
            clip(&hb.host.hostname),
            clip(&hb.host.os),
            clip(&hb.host.kernel),
            clip(&hb.host.arch),
            clip(&hb.host.agent_version),
            hb.host.protocol,
            serde_json::to_string(&hb.capabilities).unwrap_or_default(),
            serde_json::to_string(&hb.services.iter().take(200).collect::<Vec<_>>()).unwrap_or_default(),
            serde_json::to_string(&hb.metrics).unwrap_or_default(),
            a.server_id
        ],
    )?;
    db.execute(
        "INSERT OR REPLACE INTO metrics (server_id, at, cpu, mem_used, mem_total, swap_used, swap_total, load1, net_rx,
             net_tx, disk_used, disk_total) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            a.server_id,
            now,
            m.cpu_pct.clamp(0.0, 100.0),
            m.mem_used as i64,
            m.mem_total as i64,
            m.swap_used as i64,
            m.swap_total as i64,
            m.load1,
            m.net_rx_bps.max(0.0),
            m.net_tx_bps.max(0.0),
            disk_used as i64,
            disk_total as i64
        ],
    )?;
    let rotate_key: bool = db.query_row(
        "SELECT rotate_requested_at IS NOT NULL FROM servers WHERE id = ?1",
        [a.server_id],
        |r| r.get(0),
    )?;
    Ok(Json(HeartbeatResponse {
        heartbeat_secs: HEARTBEAT_SECS,
        server_time: now,
        rotate_key,
    }))
}

/// The agent's new public key, signed with its current key, after an administrator asked for a rotation. Sent again
/// signed with the new key, it confirms the rotation (the agent restarts mid-rotation).
async fn rotate(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<RotateResponse>> {
    let a = verify_agent(&s, &method, &uri, &headers, &body)?;
    let req: RotateRequest = parse(&body)?;
    let key = sign::unb64(&req.public_key)
        .filter(|k| k.len() == 32)
        .ok_or_else(|| ApiError::bad_request("public_key is a base64 Ed25519 public key"))?;
    let db = s.db();
    let (current, requested, rotated): (Vec<u8>, Option<i64>, Option<i64>) = db.query_row(
        "SELECT agent_key, rotate_requested_at, key_rotated_at FROM servers WHERE id = ?1",
        [a.server_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let now = store::now();
    if key == current {
        // Already stored: this request was signed with it, so the agent holds it.
        return Ok(Json(RotateResponse {
            rotated_at: rotated.unwrap_or(now),
        }));
    }
    if requested.is_none() {
        return Err(ApiError::conflict(
            "no key rotation was requested for this agent",
        ));
    }
    db.execute(
        "UPDATE servers SET agent_key = ?1, rotate_requested_at = NULL, key_rotated_at = ?2 WHERE id = ?3",
        params![key, now, a.server_id],
    )?;
    audit(
        &db,
        Audit {
            actor: None,
            action: "agent_key_rotated",
            target: Some(format!("server {}", a.server_name)),
            outcome: "ok",
            ip: Some(&ip),
            detail: Some(format!("agent {}", a.agent_id)),
        },
    );
    Ok(Json(RotateResponse { rotated_at: now }))
}

/// Claims the agent's oldest queued job, if execution is not stopped. Returns it signed.
fn claim(s: &Shared, a: &AgentCtx) -> ApiResult<Option<SignedJob>> {
    let now = store::now();
    let db = s.db();
    if controls::emergency_stop(&db)?.is_some() {
        return Ok(None);
    }
    let row = db
        .query_row(
            "SELECT id, job_id, action, params, timeout_secs FROM executions
             WHERE agent_id = ?1 AND status = 'queued' AND expires_at > ?2 ORDER BY id LIMIT 1",
            params![a.agent_id, now],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((id, job_id, action, params_json, timeout)) = row else {
        return Ok(None);
    };
    let claimed = db.execute(
        "UPDATE executions SET status = 'dispatched', dispatched_at = ?1, deadline_at = ?2 WHERE id = ?3 AND status = 'queued'",
        params![now, now + JOB_START_WINDOW_SECS + timeout + RESULT_GRACE_SECS, id],
    )?;
    if claimed != 1 {
        return Ok(None);
    }
    let params: Map<String, Value> = serde_json::from_str(&params_json)
        .map_err(|_| ApiError::internal("stored execution parameters are not a JSON object"))?;
    let job = Job {
        id: job_id,
        agent_id: a.agent_id.clone(),
        action,
        params,
        issued_at: now,
        expires_at: now + JOB_START_WINDOW_SECS,
        timeout_secs: timeout as u64,
    };
    let signature = s.signer.sign(&sign::job_message(&job));
    Ok(Some(SignedJob { job, signature }))
}

async fn poll(
    State(s): State<Shared>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<PollResponse>> {
    let a = verify_agent(&s, &method, &uri, &headers, &body)?;
    let waiter = s.dispatch.waiter(&a.agent_id);
    let until = tokio::time::Instant::now() + Duration::from_secs(POLL_HOLD_SECS);
    loop {
        // Register interest before looking, so a job queued between the look and the wait still wakes us.
        let notified = waiter.notified();
        if let Some(job) = claim(&s, &a)? {
            return Ok(Json(PollResponse { job: Some(job) }));
        }
        if tokio::time::timeout_at(until, notified).await.is_err() {
            return Ok(Json(PollResponse { job: None }));
        }
    }
}

fn clip_bytes(s: &str, max: usize) -> (&str, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

async fn result(
    State(s): State<Shared>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let a = verify_agent(&s, &method, &uri, &headers, &body)?;
    let r: JobResult = parse(&body)?;
    let db = s.db();
    let row = db
        .query_row(
            "SELECT id, status, summary, class, requested_by FROM executions WHERE job_id = ?1 AND agent_id = ?2",
            params![r.job_id, a.agent_id],
            |x| {
                Ok((
                    x.get::<_, i64>(0)?,
                    x.get::<_, String>(1)?,
                    x.get::<_, String>(2)?,
                    x.get::<_, String>(3)?,
                    x.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((id, status, summary, class, requested_by)) = row else {
        return Err(ApiError::not_found("job for this agent"));
    };
    if status != "dispatched" && status != "lost" {
        // Already recorded (a retried delivery): acknowledge so the agent drops its spooled copy.
        return Ok(Json(
            json!({ "accepted": false, "reason": format!("already {status}") }),
        ));
    }
    let (out, t1) = clip_bytes(&r.stdout, MAX_OUTPUT_BYTES);
    let (err, t2) = clip_bytes(&r.stderr, MAX_OUTPUT_BYTES);
    let data = serde_json::to_string(&r.data).unwrap_or_default();
    let (data, t3) = clip_bytes(&data, 256 * 1024);
    let data = if t3 { "null" } else { data };
    let now = store::now();
    let err_msg = r
        .error
        .as_deref()
        .map(|e| e.chars().take(2000).collect::<String>());
    db.execute(
        "UPDATE executions SET status = ?1, started_at = ?2, finished_at = ?3, exit_code = ?4, stdout = ?5, stderr = ?6,
             data = ?7, error = ?8, truncated = ?9 WHERE id = ?10",
        params![
            r.status.as_str(),
            r.started_at.clamp(0, now + MAX_SKEW_SECS),
            r.finished_at.clamp(0, now + MAX_SKEW_SECS),
            r.exit_code,
            out,
            err,
            data,
            err_msg,
            r.truncated || t1 || t2 || t3,
            id
        ],
    )?;
    if class != "observe" || r.status == protocol::ResultStatus::Rejected {
        audit(
            &db,
            Audit {
                actor: Some(&requested_by),
                action: "execution_result",
                target: Some(format!("server {}", a.server_name)),
                outcome: r.status.as_str(),
                ip: None,
                detail: Some(match &err_msg {
                    Some(e) => format!("{summary}: {e}"),
                    None => summary,
                }),
            },
        );
    }
    Ok(Json(json!({ "accepted": true })))
}
