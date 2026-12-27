//! Health probes, the overview, the audit log, execution policy and the emergency stop (FR-31, FR-33, FR-60).

use super::{ApiError, ApiResult, Auth, Body, Page, Q, Role, Shared, paged};
use crate::controls;
use crate::engine;
use crate::store::{self, Audit, audit, iso};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use opspilot_core::actions::Class;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/overview", get(overview))
        .route("/audit", get(audit_log))
        .route("/audit/verify", get(verify_audit))
        .route("/system/info", get(info))
        .route("/system/policy", get(get_policy).put(put_policy))
        .route("/system/emergency-stop", post(emergency_stop))
}

pub async fn healthz() -> &'static str {
    "ok"
}

pub async fn readyz(State(s): State<Shared>) -> (StatusCode, &'static str) {
    match s.db().query_row("SELECT 1", [], |r| r.get::<_, i64>(0)) {
        Ok(_) => (StatusCode::OK, "ready"),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "state database unavailable",
        ),
    }
}

async fn info(State(s): State<Shared>, _a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    Ok(Json(json!({
        "version": opspilot_core::VERSION,
        "protocol": { "min": opspilot_core::protocol::MIN_PROTOCOL, "max": opspilot_core::protocol::PROTOCOL },
        "schema_version": store::schema_version(&db)?,
        "transport": s.transport.as_str(),
        "public_url": s.settings.public_url,
        "uptime_secs": s.started.elapsed().as_secs(),
        "emergency_stop": controls::emergency_stop(&db)?,
        "control_plane_key": opspilot_core::sign::b64(&s.signer.public_key()),
    })))
}

/// One request answers "is my infrastructure healthy, what is running, what failed".
async fn overview(State(s): State<Shared>, a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    let now = store::now();
    // A user limited to server groups sees only those servers, their executions and their alerts.
    let scope = a.scope(&db)?;
    let in_scope = super::server_in_scope;
    let mut counts = std::collections::BTreeMap::<&str, i64>::new();
    let mut attention = vec![];
    {
        let mut st = db.prepare(&format!(
            "SELECT id, name, agent_id IS NOT NULL, revoked_at IS NOT NULL, last_seen, services, last_metrics, agent_version FROM servers WHERE {}",
            in_scope("id", 1)
        ))?;
        let rows = st.query_map([&scope], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, bool>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        })?;
        let min_agent = store::meta(&db, controls::MIN_AGENT_KEY)?;
        for row in rows {
            let (id, name, enrolled, revoked, last_seen, services, metrics, version) = row?;
            let status = engine::agent_status(enrolled, revoked, last_seen, now);
            *counts.entry(status).or_default() += 1;
            let mut reasons = vec![];
            if matches!(status, "stale" | "offline") {
                reasons.push(format!(
                    "agent {status}: last heartbeat {} s ago",
                    last_seen.map_or(0, |t| now - t)
                ));
            }
            if enrolled && !revoked && controls::outdated(version.as_deref(), min_agent.as_deref())
            {
                reasons.push(format!(
                    "agent {} is older than the minimum {}",
                    version.as_deref().unwrap_or("of unknown version"),
                    min_agent.as_deref().unwrap_or_default()
                ));
            }
            if status == "online" {
                let failed: Vec<String> = services
                    .and_then(|s| {
                        serde_json::from_str::<Vec<opspilot_core::protocol::ServiceState>>(&s).ok()
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|s| s.state == "failed")
                    .map(|s| s.unit)
                    .collect();
                if !failed.is_empty() {
                    reasons.push(format!("failed service(s): {}", failed.join(", ")));
                }
                if let Some(m) = metrics.and_then(|m| {
                    serde_json::from_str::<opspilot_core::protocol::MetricSample>(&m).ok()
                }) {
                    for d in &m.disks {
                        if d.total > 0 && d.used as f64 / d.total as f64 >= 0.9 {
                            reasons.push(format!(
                                "disk {} at {:.0} %",
                                d.mount,
                                100.0 * d.used as f64 / d.total as f64
                            ));
                        }
                    }
                    if m.mem_total > 0 && m.mem_used as f64 / m.mem_total as f64 >= 0.95 {
                        reasons.push(format!(
                            "memory at {:.0} %",
                            100.0 * m.mem_used as f64 / m.mem_total as f64
                        ));
                    }
                }
            }
            if !reasons.is_empty() {
                attention.push(json!({ "server": { "id": id, "name": name }, "status": status, "reasons": reasons }));
            }
        }
    }
    let checks: (i64, i64, i64) = db.query_row(
        "SELECT count(*) FILTER (WHERE status = 'up'), count(*) FILTER (WHERE status = 'down'), count(*) FILTER (WHERE status = 'unknown') FROM checks WHERE enabled = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let mut st = db.prepare("SELECT id, name, target, last_error, status_since FROM checks WHERE enabled = 1 AND status = 'down' ORDER BY name")?;
    let down_checks = st
        .query_map([], |r| Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "target": r.get::<_, String>(2)?,
                                         "error": r.get::<_, Option<String>>(3)?, "since": store::iso_opt(r.get(4)?) })))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let exec = |sql: &str| -> rusqlite::Result<Vec<J>> {
        let mut st = db.prepare(sql)?;
        st.query_map(rusqlite::params![now - 86_400, scope], |r| {
            Ok(json!({ "id": r.get::<_, i64>(0)?, "server": r.get::<_, String>(1)?, "summary": r.get::<_, String>(2)?,
                       "status": r.get::<_, String>(3)?, "requested_by": r.get::<_, String>(4)?, "created_at": iso(r.get(5)?),
                       "error": r.get::<_, Option<String>>(6)? }))
        })?
        .collect()
    };
    let running = exec(&format!(
        "SELECT id, server_name, summary, status, requested_by, created_at, error FROM executions WHERE status IN ('queued', 'dispatched') AND created_at >= ?1 - 864000 AND {} ORDER BY id DESC LIMIT 20",
        in_scope("server_id", 2)
    ))?;
    let failed = exec(&format!(
        "SELECT id, server_name, summary, status, requested_by, created_at, error FROM executions WHERE status IN ('failed', 'rejected', 'timed_out', 'lost', 'expired') AND created_at >= ?1 AND {} ORDER BY id DESC LIMIT 10",
        in_scope("server_id", 2)
    ))?;
    let (total24, ok24): (i64, i64) = db.query_row(
        &format!(
            "SELECT count(*), count(*) FILTER (WHERE status = 'succeeded') FROM executions WHERE created_at >= ?1 AND {}",
            in_scope("server_id", 2)
        ),
        rusqlite::params![now - 86_400, scope],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let list = |sql: &str,
                f: fn(&rusqlite::Row) -> rusqlite::Result<J>|
     -> rusqlite::Result<Vec<J>> { db.prepare(sql)?.query_map([], f)?.collect() };
    let alerts: Vec<J> = db
        .prepare(&format!(
            "SELECT id, rule_name, subject, severity, message, started_at, incident_id FROM alerts
             WHERE status = 'firing' AND (server_id IS NULL OR {})
             ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'major' THEN 1 ELSE 2 END, id DESC LIMIT 20",
            in_scope("server_id", 1)
        ))?
        .query_map([&scope], |r| {
            Ok(json!({ "id": r.get::<_, i64>(0)?, "rule": r.get::<_, String>(1)?, "subject": r.get::<_, String>(2)?,
                       "severity": r.get::<_, String>(3)?, "message": r.get::<_, String>(4)?, "since": iso(r.get(5)?),
                       "incident_id": r.get::<_, Option<i64>>(6)? }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let incidents = list(
        "SELECT id, title, severity, status, created_at FROM incidents WHERE status <> 'resolved' ORDER BY id DESC LIMIT 10",
        |r| {
            Ok(
                json!({ "id": r.get::<_, i64>(0)?, "title": r.get::<_, String>(1)?, "severity": r.get::<_, String>(2)?,
                       "status": r.get::<_, String>(3)?, "created_at": iso(r.get(4)?) }),
            )
        },
    )?;
    let (approvals, runs): (i64, i64) = db.query_row(
        "SELECT (SELECT count(*) FROM approvals WHERE status = 'pending'),
                (SELECT count(*) FROM runs WHERE status = 'running')",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(Json(json!({
        "alerts": alerts, "incidents": incidents, "pending_approvals": approvals, "running_runs": runs,
        "servers": counts, "attention": attention,
        "checks": { "up": checks.0, "down": checks.1, "unknown": checks.2, "failing": down_checks },
        "executions": { "active": running, "recent_failures": failed, "last_24h": { "total": total24, "succeeded": ok24 } },
        "emergency_stop": controls::emergency_stop(&db)?,
        "maintenance": super::notifications::active(&db, scope.as_deref())?,
    })))
}

#[derive(Deserialize, Default)]
struct AuditFilter {
    actor: Option<String>,
    action: Option<String>,
    limit: Option<u32>,
    cursor: Option<i64>,
}

async fn audit_log(State(s): State<Shared>, a: Auth, Q(f): Q<AuditFilter>) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    let page = Page {
        limit: f.limit,
        cursor: f.cursor,
    };
    let limit = page.limit();
    let db = s.db();
    let mut st = db.prepare(
        "SELECT id, at, actor, action, target, outcome, ip, detail FROM audit
         WHERE id < ?1 AND (?2 IS NULL OR actor = ?2) AND (?3 IS NULL OR action = ?3) ORDER BY id DESC LIMIT ?4",
    )?;
    let items = st
        .query_map(params![page.before(), f.actor, f.action, limit + 1], |r| {
            let id: i64 = r.get(0)?;
            Ok((id, json!({ "id": id, "at": iso(r.get(1)?), "actor": r.get::<_, Option<String>>(2)?, "action": r.get::<_, String>(3)?,
                            "target": r.get::<_, Option<String>>(4)?, "outcome": r.get::<_, String>(5)?,
                            "ip": r.get::<_, Option<String>>(6)?, "detail": r.get::<_, Option<String>>(7)? })))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(paged(items, limit))
}

#[derive(Deserialize)]
struct VerifyQ {
    /// `<id>:<hash>` noted earlier.
    anchor: Option<String>,
}

/// Clears the verification flag even when the request is dropped mid-way (client gone).
struct Verifying<'a>(&'a std::sync::atomic::AtomicBool);
impl Drop for Verifying<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// FR-61: recomputes the audit chain on its own read-only connection, so the API is not held meanwhile.
async fn verify_audit(State(s): State<Shared>, a: Auth, Q(q): Q<VerifyQ>) -> ApiResult<Json<J>> {
    use std::sync::atomic::Ordering;
    a.require(Role::Admin)?;
    let anchor = match q.anchor.as_deref() {
        Some(v) => Some(
            store::parse_anchor(v)
                .ok_or_else(|| ApiError::bad_request("anchor: expected <id>:<64 hex digits>"))?,
        ),
        None => None,
    };
    if s.verifying.swap(true, Ordering::AcqRel) {
        return Err(ApiError::conflict("a verification is already running"));
    }
    let busy = Verifying(&s.verifying);
    let path = s.settings.data_dir.join("state.db");
    let r = super::blocking(move || {
        let c = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        c.busy_timeout(std::time::Duration::from_secs(10))?;
        Ok(store::verify_audit_from(&c, anchor.as_ref())?)
    })
    .await;
    drop(busy);
    let r = r?;
    let intact = r.problem.is_none() && r.anchor_ok != Some(false);
    let anchor = format!("{}:{}", r.last_id, r.head);
    // Recorded after the check, so the anchor returned is the log as it was verified.
    audit(
        &s.db(),
        Audit {
            actor: Some(&a.username),
            action: "audit_verify",
            target: None,
            outcome: if intact { "ok" } else { "broken" },
            ip: Some(&a.ip),
            detail: Some(match (&r.problem, r.anchor_status()) {
                (Some((id, why)), _) => format!("broken at record {id}: {why}"),
                (None, Some(st @ ("missing" | "differs"))) => {
                    format!("anchor {st}; {} record(s)", r.records)
                }
                _ => format!("{} record(s); anchor {anchor}", r.records),
            }),
        },
    );
    Ok(Json(json!({
        "intact": intact, "records": r.records, "last_id": r.last_id,
        "head": r.head, "anchor": anchor, "anchor_matches": r.anchor_ok, "anchor_status": r.anchor_status(),
        "broken_at": r.problem.as_ref().map(|p| p.0), "reason": r.problem.map(|p| p.1),
        "verified_at": store::iso(store::now()),
    })))
}

fn policy_json(db: &rusqlite::Connection) -> ApiResult<J> {
    let mut roles = serde_json::Map::new();
    let mut approval = serde_json::Map::new();
    for c in [Class::Observe, Class::Operate, Class::Disruptive] {
        roles.insert(
            c.as_str().into(),
            json!(controls::required_role(db, c)?.as_str()),
        );
        approval.insert(
            c.as_str().into(),
            json!(controls::approval_required(db, c)?),
        );
    }
    Ok(
        json!({ "required_role": roles, "approval": approval, "min_agent_version": store::meta(db, controls::MIN_AGENT_KEY)? }),
    )
}

async fn get_policy(State(s): State<Shared>, _a: Auth) -> ApiResult<Json<J>> {
    Ok(Json(policy_json(&s.db())?))
}

#[derive(Deserialize)]
struct PolicyReq {
    #[serde(default)]
    required_role: std::collections::BTreeMap<String, Role>,
    /// Classes whose executions need a second person's approval.
    #[serde(default)]
    approval: std::collections::BTreeMap<String, bool>,
    /// `major.minor.patch`; an empty string removes the minimum. Older agents are flagged, never refused.
    min_agent_version: Option<String>,
}

async fn put_policy(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<PolicyReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    let mut db = s.db();
    let class = |c: &str| {
        Class::parse(c).ok_or_else(|| ApiError::bad_request(format!("unknown class {c:?}")))
    };
    // All or nothing: a refused part leaves the policy as it was, so nothing changes unaudited.
    let tx = db.transaction()?;
    for (c, role) in &r.required_role {
        controls::set_required_role(&tx, class(c)?, *role).map_err(ApiError::bad_request)?;
    }
    for (c, on) in &r.approval {
        controls::set_approval_required(&tx, class(c)?, *on)?;
    }
    if let Some(v) = &r.min_agent_version {
        let v = v.trim();
        if !v.is_empty() && controls::parse_version(v).is_none() {
            return Err(ApiError::bad_request(
                "min_agent_version is major.minor.patch, such as 3.0.0",
            ));
        }
        store::set_meta(&tx, controls::MIN_AGENT_KEY, (!v.is_empty()).then_some(v))?;
    }
    tx.commit()?;
    let p = policy_json(&db)?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "policy_update",
            target: None,
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!(
                "roles {}, approval {}, minimum agent {}",
                p["required_role"], p["approval"], p["min_agent_version"]
            )),
        },
    );
    Ok(Json(p))
}

#[derive(Deserialize)]
struct StopReq {
    enabled: bool,
    reason: Option<String>,
}

async fn emergency_stop(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<StopReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    let db = s.db();
    let record = r.enabled.then(|| {
        format!(
            "{} at {}: {}",
            a.username,
            iso(store::now()),
            r.reason
                .as_deref()
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .unwrap_or("no reason given")
                .chars()
                .take(300)
                .collect::<String>()
        )
    });
    controls::set_emergency_stop(&db, record.as_deref())?;
    // While stopped, queued jobs stay queued (and expire if the stop lasts longer than their TTL).
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: if r.enabled {
                "emergency_stop_on"
            } else {
                "emergency_stop_off"
            },
            target: None,
            outcome: "ok",
            ip: Some(&a.ip),
            detail: record.clone(),
        },
    );
    Ok(Json(json!({ "emergency_stop": record })))
}
