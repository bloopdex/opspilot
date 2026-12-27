//! Executions: request an action on a server, follow it, cancel it, and the history (FR-30…33). A request passes,
//! in order: parameter validation (the catalog), the server's state, the agent's advertised capabilities, the
//! emergency stop, the class → role policy and, for disruptive actions, a typed confirmation. The decision and its
//! reasons are stored with the execution. The agent then authorizes again against its own policy.

use super::{ApiError, ApiResult, Auth, Body, Page, Q, Role, Shared, paged};
use crate::engine::{self, QUEUE_TTL_SECS};
use crate::store::{self, Audit, audit, iso, iso_opt};
use crate::{controls, crypto};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use opspilot_core::actions::{self, CATALOG, Class, Kind};
use opspilot_core::protocol::Capabilities;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/actions", get(list_actions))
        .route("/executions", get(list).post(request))
        .route("/executions/{id}", get(get_one))
        .route("/executions/{id}/cancel", post(cancel))
}

async fn list_actions(_a: Auth) -> Json<J> {
    let kind = |k: Kind| match k {
        Kind::Unit => json!({"type": "unit"}),
        Kind::Name => json!({"type": "name"}),
        Kind::Int { min, max } => json!({"type": "integer", "min": min, "max": max}),
        Kind::Choice(c) => json!({"type": "choice", "options": c}),
        Kind::Url => json!({"type": "url"}),
        Kind::Host => json!({"type": "host"}),
        Kind::Args => json!({"type": "args"}),
    };
    Json(json!({ "items": CATALOG.iter().map(|a| json!({
        "name": a.name, "class": a.class.as_str(), "summary": a.summary, "timeout_secs": a.timeout_secs,
        "params": a.params.iter().map(|p| json!({ "name": p.name, "required": p.required, "help": p.help, "kind": kind(p.kind) })).collect::<Vec<_>>(),
    })).collect::<Vec<_>>() }))
}

#[derive(Deserialize)]
struct ExecReq {
    server_id: i64,
    action: String,
    #[serde(default)]
    params: J,
    /// Why this is being done (shown in history and audit).
    reason: Option<String>,
    /// For disruptive actions: the server's name, typed by the operator.
    confirm: Option<String>,
}

/// The class a request has on this server: catalog class, or the agent-declared class of a named command.
pub fn effective_class(
    action: &actions::Action,
    params: &serde_json::Map<String, J>,
    caps: &Capabilities,
) -> Result<Class, String> {
    if action.name == "command.run" {
        let name = params.get("name").and_then(J::as_str).unwrap_or("");
        let c = caps
            .commands
            .iter()
            .find(|c| c.name == name)
            .ok_or_else(|| format!("the agent does not define a command named {name:?}"))?;
        return Class::parse(&c.class)
            .ok_or_else(|| format!("the agent reports an unknown class {:?}", c.class));
    }
    Ok(action.class)
}

/// Whether the agent advertises this request (action, service, log source). The agent re-checks; this check gives the
/// operator an immediate, explained refusal instead of a rejected job.
pub fn advertised(
    action: &actions::Action,
    params: &serde_json::Map<String, J>,
    caps: &Capabilities,
) -> Result<(), String> {
    if !caps.actions.iter().any(|a| a == action.name) {
        return Err(format!(
            "the agent on this server does not allow {} (see its agent.toml)",
            action.name
        ));
    }
    let s = |k: &str| params.get(k).and_then(J::as_str).unwrap_or("").to_string();
    if action.name.starts_with("service.") && !caps.services.contains(&s("unit")) {
        return Err(format!(
            "service {:?} is not in the agent's services.allowed",
            s("unit")
        ));
    }
    if action.name == "logs.tail" && !caps.logs.contains(&s("source")) {
        return Err(format!(
            "log source {:?} is not defined by the agent",
            s("source")
        ));
    }
    Ok(())
}

pub struct NewExecution<'a> {
    pub server_id: i64,
    pub action: &'a str,
    pub params: &'a J,
    pub requested_by: &'a str,
    pub role: Option<Role>,
    pub reason: Option<&'a str>,
    pub confirm: Option<&'a str>,
}

/// Validates, decides and queues an execution. Used by the API and (from v2) by procedures and automation.
pub fn enqueue(s: &Shared, n: NewExecution) -> ApiResult<i64> {
    let (action, params) =
        actions::validate(n.action, n.params).map_err(ApiError::unprocessable)?;
    let db = s.db();
    let row = db
        .query_row(
            "SELECT name, agent_id, revoked_at, capabilities, last_seen FROM servers WHERE id = ?1",
            [n.server_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("server"))?;
    let (server_name, agent_id, revoked, caps, last_seen) = row;
    let Some(agent_id) = agent_id.filter(|_| revoked.is_none()) else {
        return Err(ApiError::conflict(format!(
            "server {server_name} has no active agent; enroll one first"
        )));
    };
    let caps: Capabilities = caps
        .and_then(|c| serde_json::from_str(&c).ok())
        .ok_or_else(|| {
            ApiError::conflict(format!(
                "the agent on {server_name} has not reported its capabilities yet"
            ))
        })?;
    advertised(action, &params, &caps)
        .map_err(|e| ApiError::new(StatusCode::CONFLICT, "not_allowed_by_agent", e))?;
    let class = effective_class(action, &params, &caps)
        .map_err(|e| ApiError::new(StatusCode::CONFLICT, "not_allowed_by_agent", e))?;
    if let Some(stop) = controls::emergency_stop(&db)? {
        return Err(ApiError::new(
            StatusCode::LOCKED,
            "emergency_stop",
            format!("execution is halted by the emergency stop ({stop})"),
        ));
    }
    let required = controls::required_role(&db, class)?;
    let mut why = vec![format!("{} action", class.as_str())];
    match n.role {
        Some(role) => {
            if role < required {
                return Err(ApiError::forbidden(format!(
                    "{} actions need the {} role (yours: {}); an admin can change this under Settings → Policy",
                    class.as_str(),
                    required.as_str(),
                    role.as_str()
                )));
            }
            why.push(format!(
                "role {} ≥ required {}",
                role.as_str(),
                required.as_str()
            ));
        }
        None => why.push("requested by an automation policy".into()),
    }
    if class == Class::Disruptive && n.role.is_some() {
        if n.confirm != Some(server_name.as_str()) {
            return Err(ApiError::confirmation(&server_name));
        }
        why.push("confirmed by typing the server name".into());
    }
    let reason = n
        .reason
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| r.chars().take(500).collect::<String>());
    let timeout = if action.name == "command.run" {
        let name = params.get("name").and_then(J::as_str).unwrap_or("");
        caps.commands
            .iter()
            .find(|c| c.name == name)
            .map_or(action.timeout_secs, |c| c.timeout_secs.clamp(1, 600))
    } else {
        action.timeout_secs
    };
    let now = store::now();
    let job_id = format!("job_{}", opspilot_core::hex(&crypto::random_bytes::<16>()));
    let summary = actions::describe(action.name, &params);
    let decision = format!("allowed: {}", why.join("; "));
    db.execute(
        "INSERT INTO executions (job_id, server_id, server_name, agent_id, action, params, class, summary, status, requested_by,
             reason, decision, timeout_secs, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            job_id,
            n.server_id,
            server_name,
            agent_id,
            action.name,
            J::Object(params).to_string(),
            class.as_str(),
            summary,
            n.requested_by,
            reason,
            decision,
            timeout as i64,
            now,
            now + QUEUE_TTL_SECS
        ],
    )?;
    let id = db.last_insert_rowid();
    if class != Class::Observe {
        audit(
            &db,
            Audit {
                actor: Some(n.requested_by),
                action: "execution_request",
                target: Some(format!("server {server_name}")),
                outcome: "queued",
                ip: None,
                detail: Some(format!("{summary} — {decision}")),
            },
        );
    }
    drop(db);
    if last_seen.is_none_or(|t| now - t >= engine::OFFLINE_SECS) {
        eprintln!(
            "opspilot-server: job {job_id} queued for offline agent {agent_id}; it expires in {QUEUE_TTL_SECS} s"
        );
    }
    s.dispatch.wake(&agent_id);
    Ok(id)
}

async fn request(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<ExecReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Operator)?;
    if !s.allow("execute", &a.username, 60, 60) {
        return Err(ApiError::rate_limited());
    }
    let id = enqueue(
        &s,
        NewExecution {
            server_id: r.server_id,
            action: &r.action,
            params: &r.params,
            requested_by: &a.username,
            role: Some(a.role),
            reason: r.reason.as_deref(),
            confirm: r.confirm.as_deref(),
        },
    )
    .inspect_err(|e| {
        if e.status == StatusCode::FORBIDDEN || e.status == StatusCode::LOCKED {
            audit(
                &s.db(),
                Audit {
                    actor: Some(&a.username),
                    action: "execution_request",
                    target: Some(format!("server #{}", r.server_id)),
                    outcome: "denied",
                    ip: Some(&a.ip),
                    detail: Some(format!("{}: {}", r.action, e.message)),
                },
            );
        }
    })?;
    Ok((StatusCode::CREATED, Json(load(&s.db(), id)?)))
}

const COLS: &str = "id, job_id, server_id, server_name, action, params, class, summary, status, requested_by, reason, decision,
    timeout_secs, created_at, dispatched_at, started_at, finished_at, exit_code, error, truncated, cancelled_by, expires_at";

fn row_json(r: &rusqlite::Row, full: bool) -> rusqlite::Result<J> {
    let created: i64 = r.get(13)?;
    let started: Option<i64> = r.get(15)?;
    let finished: Option<i64> = r.get(16)?;
    let mut v = json!({
        "id": r.get::<_, i64>(0)?, "job_id": r.get::<_, String>(1)?,
        "server": { "id": r.get::<_, Option<i64>>(2)?, "name": r.get::<_, String>(3)? },
        "action": r.get::<_, String>(4)?, "params": serde_json::from_str::<J>(&r.get::<_, String>(5)?).unwrap_or(J::Null),
        "class": r.get::<_, String>(6)?, "summary": r.get::<_, String>(7)?, "status": r.get::<_, String>(8)?,
        "requested_by": r.get::<_, String>(9)?, "reason": r.get::<_, Option<String>>(10)?,
        "decision": r.get::<_, String>(11)?, "timeout_secs": r.get::<_, i64>(12)?,
        "created_at": iso(created), "dispatched_at": iso_opt(r.get(14)?), "started_at": iso_opt(started),
        "finished_at": iso_opt(finished), "exit_code": r.get::<_, Option<i32>>(17)?, "error": r.get::<_, Option<String>>(18)?,
        "truncated": r.get::<_, bool>(19)?, "cancelled_by": r.get::<_, Option<String>>(20)?,
        "expires_at": iso(r.get(21)?),
        "duration_ms": match (started, finished) { (Some(a), Some(b)) => Some((b - a) * 1000), _ => None },
    });
    if full {
        v["stdout"] = J::from(r.get::<_, Option<String>>(22)?);
        v["stderr"] = J::from(r.get::<_, Option<String>>(23)?);
        v["data"] = r
            .get::<_, Option<String>>(24)?
            .and_then(|d| serde_json::from_str(&d).ok())
            .unwrap_or(J::Null);
    }
    Ok(v)
}

pub fn load(db: &rusqlite::Connection, id: i64) -> ApiResult<J> {
    db.query_row(
        &format!("SELECT {COLS}, stdout, stderr, data FROM executions WHERE id = ?1"),
        [id],
        |r| row_json(r, true),
    )
    .optional()?
    .ok_or_else(|| ApiError::not_found("execution"))
}

#[derive(Deserialize, Default)]
struct Filter {
    server_id: Option<i64>,
    status: Option<String>,
    action: Option<String>,
    requested_by: Option<String>,
    limit: Option<u32>,
    cursor: Option<i64>,
}

async fn list(State(s): State<Shared>, _a: Auth, Q(f): Q<Filter>) -> ApiResult<Json<J>> {
    let page = Page {
        limit: f.limit,
        cursor: f.cursor,
    };
    let db = s.db();
    let limit = page.limit();
    let mut st = db.prepare(&format!(
        "SELECT {COLS} FROM executions WHERE id < ?1 AND (?2 IS NULL OR server_id = ?2) AND (?3 IS NULL OR status = ?3)
             AND (?4 IS NULL OR action = ?4) AND (?5 IS NULL OR requested_by = ?5)
         ORDER BY id DESC LIMIT ?6"
    ))?;
    let items = st
        .query_map(
            params![
                page.before(),
                f.server_id,
                f.status,
                f.action,
                f.requested_by,
                limit + 1
            ],
            |r| Ok((r.get::<_, i64>(0)?, row_json(r, false)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(paged(items, limit))
}

async fn get_one(State(s): State<Shared>, _a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    Ok(Json(load(&s.db(), id)?))
}

async fn cancel(State(s): State<Shared>, a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    let n = db.execute(
        "UPDATE executions SET status = 'cancelled', finished_at = ?1, cancelled_by = ?2, error = 'cancelled before the agent took it'
         WHERE id = ?3 AND status = 'queued'",
        params![store::now(), a.username, id],
    )?;
    if n == 0 {
        let status: String = db
            .query_row("SELECT status FROM executions WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| ApiError::not_found("execution"))?;
        return Err(ApiError::conflict(match status.as_str() {
            "dispatched" => {
                "the agent already took this job; it runs to completion or its timeout".to_string()
            }
            other => format!("the execution is already {other}"),
        }));
    }
    let v = load(&db, id)?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "execution_cancel",
            target: Some(format!(
                "server {}",
                v["server"]["name"].as_str().unwrap_or("")
            )),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: v["summary"].as_str().map(String::from),
        },
    );
    Ok(Json(v))
}
