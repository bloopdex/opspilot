//! Executions: request an action on a server, follow it, cancel it, and the history (FR-30…33). A request passes,
//! in order: parameter validation (the catalog), the server's state, the agent's advertised capabilities, the
//! emergency stop, the class → role policy and, for disruptive actions, a typed confirmation. The decision and its
//! reasons are stored with the execution. The agent then authorizes again against its own policy.

use super::{ApiError, ApiResult, Auth, Body, Page, Q, Role, Shared, paged};
use crate::engine::{self, QUEUE_TTL_SECS};
use crate::store::{self, Audit, audit, iso, iso_opt};
use crate::{controls, crypto, graph};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use opspilot_core::actions::{self, CATALOG, Class, Kind};
use opspilot_core::protocol::Capabilities;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/actions", get(list_actions))
        .route("/executions", get(list).post(request))
        .route("/executions/{id}", get(get_one))
        .route("/executions/{id}/cancel", post(cancel))
        .route("/impact", get(impact))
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
    incident_id: Option<i64>,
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

/// How a request was authorized.
pub enum Authorized<'a> {
    /// A signed-in user, now: the class → role policy, a typed confirmation for disruptive actions, then the
    /// approval policy.
    User {
        role: Role,
        confirm: Option<&'a str>,
    },
    /// Authorized earlier, with the explanation: a procedure run that was started, an approval that was granted. The
    /// catalog, the server's agent and the emergency stop are checked again now, and so is everything that
    /// authorization assumed: the class, the server, and a human requester's current account and role.
    Earlier {
        why: String,
        /// The classes that authorization covered. A class can change later (a host re-declares a named command).
        classes: Vec<Class>,
        /// For a held request: the server it named. Server ids can be reused after a delete.
        server_name: Option<String>,
    },
}

pub struct NewExecution<'a> {
    pub server_id: i64,
    pub action: &'a str,
    pub params: &'a J,
    pub requested_by: &'a str,
    pub auth: Authorized<'a>,
    /// Why this is being done (shown in history and audit).
    pub reason: Option<&'a str>,
    pub run_id: Option<i64>,
    pub incident_id: Option<i64>,
}

/// A request checked against the catalog, the server and its agent: everything except the caller's authority.
pub struct Planned {
    pub action: &'static actions::Action,
    pub params: serde_json::Map<String, J>,
    pub class: Class,
    pub server_name: String,
    pub agent_id: String,
    pub timeout_secs: u64,
    pub summary: String,
    /// Resources the request may affect (empty for observe actions).
    pub impact: Vec<J>,
    pub offline: bool,
}

pub fn plan(db: &Connection, server_id: i64, action: &str, params: &J) -> ApiResult<Planned> {
    let (action, params) = actions::validate(action, params).map_err(ApiError::unprocessable)?;
    let row = db
        .query_row(
            "SELECT name, agent_id, revoked_at, capabilities, last_seen FROM servers WHERE id = ?1",
            [server_id],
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
    let timeout_secs = if action.name == "command.run" {
        let name = params.get("name").and_then(J::as_str).unwrap_or("");
        caps.commands
            .iter()
            .find(|c| c.name == name)
            .map_or(action.timeout_secs, |c| c.timeout_secs.clamp(1, 600))
    } else {
        action.timeout_secs
    };
    let impact = if class == Class::Observe {
        vec![]
    } else {
        graph::impact(db, server_id, graph::unit_of(action.name, &params))?
    };
    Ok(Planned {
        summary: actions::describe(action.name, &params),
        action,
        params,
        class,
        server_name,
        agent_id,
        timeout_secs,
        impact,
        offline: last_seen.is_none_or(|t| store::now() - t >= engine::OFFLINE_SECS),
    })
}

/// The result of a request: queued, or held for a second person's approval.
pub enum Enqueued {
    Queued(i64),
    Held(i64),
}

/// An approval request expires after this long; nothing runs from an expired one.
pub const APPROVAL_TTL_SECS: i64 = 3600;

pub fn incident_exists(db: &Connection, id: Option<i64>) -> ApiResult<()> {
    match id {
        Some(i)
            if !db.query_row(
                "SELECT EXISTS (SELECT 1 FROM incidents WHERE id = ?1)",
                [i],
                |r| r.get(0),
            )? =>
        {
            Err(ApiError::not_found("incident"))
        }
        _ => Ok(()),
    }
}

/// Validates, decides and queues an execution (or holds it for approval). Used by the API, procedure runs and
/// granted approvals.
pub fn enqueue(s: &Shared, n: NewExecution) -> ApiResult<Enqueued> {
    let db = s.db();
    let p = plan(&db, n.server_id, n.action, n.params)?;
    if let Some(stop) = controls::emergency_stop(&db)? {
        return Err(ApiError::new(
            StatusCode::LOCKED,
            "emergency_stop",
            format!("execution is halted by the emergency stop ({stop})"),
        ));
    }
    incident_exists(&db, n.incident_id)?;
    let required = controls::required_role(&db, p.class)?;
    let mut why = vec![format!("{} action", p.class.as_str())];
    let mut hold = false;
    match &n.auth {
        Authorized::User { role, confirm } => {
            if *role < required {
                return Err(ApiError::forbidden(format!(
                    "{} actions need the {} role (yours: {}); an admin can change this under Settings → Policy",
                    p.class.as_str(),
                    required.as_str(),
                    role.as_str()
                )));
            }
            why.push(format!(
                "role {} ≥ required {}",
                role.as_str(),
                required.as_str()
            ));
            if p.class == Class::Disruptive {
                if *confirm != Some(p.server_name.as_str()) {
                    return Err(ApiError::confirmation(&p.server_name));
                }
                why.push("confirmed by typing the server name".into());
            }
            hold = controls::approval_required(&db, p.class)?;
        }
        Authorized::Earlier {
            why: e,
            classes,
            server_name,
        } => {
            if !classes.contains(&p.class) {
                return Err(ApiError::forbidden(format!(
                    "{} is now a {} action, which this was not authorized for",
                    p.summary,
                    p.class.as_str()
                )));
            }
            if server_name.as_ref().is_some_and(|n| *n != p.server_name) {
                return Err(ApiError::conflict(format!(
                    "the request named server {}; that server is gone",
                    server_name.as_deref().unwrap_or("")
                )));
            }
            // Automations ("automation:<name>", never a username) are checked by their own policy.
            if !n.requested_by.starts_with("automation:") {
                let user: Option<(String, bool)> = db
                    .query_row(
                        "SELECT role, disabled FROM users WHERE username = ?1",
                        [n.requested_by],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let role = user.and_then(|(r, off)| (!off).then(|| Role::parse(&r)).flatten());
                if role.is_none_or(|r| r < required) {
                    return Err(ApiError::forbidden(format!(
                        "{} can no longer request {} actions (account disabled or removed, or role changed)",
                        n.requested_by,
                        p.class.as_str()
                    )));
                }
            }
            why.push(e.clone());
        }
    }
    if let Some(i) = graph::summary(&p.impact) {
        why.push(i);
    }
    let reason = n
        .reason
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| r.chars().take(500).collect::<String>());
    let now = store::now();
    if hold {
        let request = json!({
            "server_id": n.server_id, "action": p.action.name, "params": J::Object(p.params.clone()),
            "reason": reason, "incident_id": n.incident_id, "decision": why.join("; "), "server_name": p.server_name,
        });
        db.execute(
            "INSERT INTO approvals (kind, request, class, summary, requested_by, required_role, status, created_at, expires_at)
             VALUES ('execution', ?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
            params![
                request.to_string(),
                p.class.as_str(),
                format!("{} on {}", p.summary, p.server_name),
                n.requested_by,
                required.as_str(),
                now,
                now + APPROVAL_TTL_SECS
            ],
        )?;
        let id = db.last_insert_rowid();
        audit(
            &db,
            Audit {
                actor: Some(n.requested_by),
                action: "approval_request",
                target: Some(format!("server {}", p.server_name)),
                outcome: "pending",
                ip: None,
                detail: Some(format!(
                    "{} — needs a second person ({} or above)",
                    p.summary,
                    required.as_str()
                )),
            },
        );
        return Ok(Enqueued::Held(id));
    }
    let job_id = format!("job_{}", opspilot_core::hex(&crypto::random_bytes::<16>()));
    let decision = format!("allowed: {}", why.join("; "));
    db.execute(
        "INSERT INTO executions (job_id, server_id, server_name, agent_id, action, params, class, summary, status, requested_by,
             reason, decision, timeout_secs, created_at, expires_at, run_id, incident_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            job_id,
            n.server_id,
            p.server_name,
            p.agent_id,
            p.action.name,
            J::Object(p.params).to_string(),
            p.class.as_str(),
            p.summary,
            n.requested_by,
            reason,
            decision,
            p.timeout_secs as i64,
            now,
            now + QUEUE_TTL_SECS,
            n.run_id,
            n.incident_id
        ],
    )?;
    let id = db.last_insert_rowid();
    if let Some(inc) = n.incident_id {
        store::incident_event(
            &db,
            inc,
            Some(n.requested_by),
            "execution",
            &format!("execution #{id}: {} on {}", p.summary, p.server_name),
            Some(id),
        );
    }
    if p.class != Class::Observe {
        audit(
            &db,
            Audit {
                actor: Some(n.requested_by),
                action: "execution_request",
                target: Some(format!("server {}", p.server_name)),
                outcome: "queued",
                ip: None,
                detail: Some(format!("{} — {decision}", p.summary)),
            },
        );
    }
    drop(db);
    if p.offline {
        eprintln!(
            "opspilot-server: job {job_id} queued for offline agent {}; it expires in {QUEUE_TTL_SECS} s",
            p.agent_id
        );
    }
    s.dispatch.wake(&p.agent_id);
    Ok(Enqueued::Queued(id))
}

#[derive(Deserialize)]
struct ImpactQ {
    server_id: i64,
    action: String,
    unit: Option<String>,
}

/// What an action on a server may affect, before it is requested (the dashboard shows it before confirmation).
async fn impact(State(s): State<Shared>, a: Auth, Q(q): Q<ImpactQ>) -> ApiResult<Json<J>> {
    let db = s.db();
    a.see_server(&db, q.server_id)?;
    let unit = q
        .unit
        .as_deref()
        .filter(|_| q.action.starts_with("service."));
    let class = CATALOG.iter().find(|a| a.name == q.action).map(|a| a.class);
    let items = if class == Some(Class::Observe) {
        vec![]
    } else {
        graph::impact(&db, q.server_id, unit)?
    };
    Ok(Json(json!({ "items": items })))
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
    a.see_server(&s.db(), r.server_id)?;
    let out = enqueue(
        &s,
        NewExecution {
            server_id: r.server_id,
            action: &r.action,
            params: &r.params,
            requested_by: &a.username,
            auth: Authorized::User {
                role: a.role,
                confirm: r.confirm.as_deref(),
            },
            reason: r.reason.as_deref(),
            run_id: None,
            incident_id: r.incident_id,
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
    match out {
        Enqueued::Queued(id) => Ok((StatusCode::CREATED, Json(load(&s.db(), id)?))),
        Enqueued::Held(id) => Ok((
            StatusCode::ACCEPTED,
            Json(json!({ "approval": super::procedures::load_approval(&s.db(), id)? })),
        )),
    }
}

const COLS: &str = "id, job_id, server_id, server_name, action, params, class, summary, status, requested_by, reason, decision,
    timeout_secs, created_at, dispatched_at, started_at, finished_at, exit_code, error, truncated, cancelled_by, expires_at,
    run_id, incident_id";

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
        "expires_at": iso(r.get(21)?), "run_id": r.get::<_, Option<i64>>(22)?, "incident_id": r.get::<_, Option<i64>>(23)?,
        "duration_ms": match (started, finished) { (Some(a), Some(b)) => Some((b - a) * 1000), _ => None },
    });
    if full {
        v["stdout"] = J::from(r.get::<_, Option<String>>(24)?);
        v["stderr"] = J::from(r.get::<_, Option<String>>(25)?);
        v["data"] = r
            .get::<_, Option<String>>(26)?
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

/// An execution on a server outside the user's scope is "not found".
fn visible(db: &rusqlite::Connection, a: &Auth, id: i64) -> ApiResult<()> {
    let server: i64 = db
        .query_row(
            "SELECT server_id FROM executions WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("execution"))?;
    a.see_server(db, server)
        .map_err(|_| ApiError::not_found("execution"))
}

async fn list(State(s): State<Shared>, a: Auth, Q(f): Q<Filter>) -> ApiResult<Json<J>> {
    let page = Page {
        limit: f.limit,
        cursor: f.cursor,
    };
    let db = s.db();
    let limit = page.limit();
    let mut st = db.prepare(&format!(
        "SELECT {COLS} FROM executions WHERE id < ?1 AND (?2 IS NULL OR server_id = ?2) AND (?3 IS NULL OR status = ?3)
             AND (?4 IS NULL OR action = ?4) AND (?5 IS NULL OR requested_by = ?5) AND {}
         ORDER BY id DESC LIMIT ?6",
        super::server_in_scope("server_id", 7)
    ))?;
    let scope = a.scope(&db)?;
    let items = st
        .query_map(
            params![
                page.before(),
                f.server_id,
                f.status,
                f.action,
                f.requested_by,
                limit + 1,
                scope
            ],
            |r| Ok((r.get::<_, i64>(0)?, row_json(r, false)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(paged(items, limit))
}

async fn get_one(State(s): State<Shared>, a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    let db = s.db();
    visible(&db, &a, id)?;
    Ok(Json(load(&db, id)?))
}

async fn cancel(State(s): State<Shared>, a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    visible(&db, &a, id)?;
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
