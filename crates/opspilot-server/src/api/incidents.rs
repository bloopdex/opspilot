//! Alert rules and alerts (FR-23), incidents (FR-50) and the resource dependency model (FR-51). Operators maintain
//! rules, incidents and resources; what may run automatically is decided by admins (automations).

use super::inventory::validate_name;
use super::{ApiError, ApiResult, Auth, Body, Page, Q, Role, Shared, paged};
use crate::alerting;
use crate::graph;
use crate::store::{self, Audit, audit, iso, iso_opt};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/alert-rules", get(list_rules).post(create_rule))
        .route("/alert-rules/{id}", put(update_rule).delete(delete_rule))
        .route("/alerts", get(list_alerts))
        .route("/incidents", get(list_incidents).post(create_incident))
        .route("/incidents/{id}", get(get_incident))
        .route("/incidents/{id}/status", post(set_status))
        .route("/incidents/{id}/notes", post(add_note))
        .route("/resources", get(list_resources).post(create_resource))
        .route(
            "/resources/{id}",
            put(update_resource).delete(delete_resource),
        )
        .route(
            "/dependencies",
            post(add_dependency).delete(remove_dependency),
        )
}

pub fn unique<'a>(what: &'static str, name: &'a str) -> impl Fn(rusqlite::Error) -> ApiError + 'a {
    move |e| match e {
        rusqlite::Error::SqliteFailure(f, _)
            if f.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            ApiError::conflict(format!("a {what} named {name} exists"))
        }
        e => e.into(),
    }
}

pub fn record(db: &Connection, a: &Auth, action: &str, target: String, detail: Option<String>) {
    audit(
        db,
        Audit {
            actor: Some(&a.username),
            action,
            target: Some(target),
            outcome: "ok",
            ip: Some(&a.ip),
            detail,
        },
    );
}

const SEVERITIES: [&str; 3] = ["minor", "major", "critical"];

// ----------------------------------------------------------------------------------------------------- alert rules

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleReq {
    name: String,
    kind: String,
    server_id: Option<i64>,
    metric: Option<String>,
    op: Option<String>,
    threshold: Option<f64>,
    #[serde(default)]
    for_secs: i64,
    check_id: Option<i64>,
    severity: String,
    #[serde(default)]
    open_incident: bool,
    #[serde(default = "yes")]
    enabled: bool,
    /// Notification channels for this rule's alerts (3.0).
    #[serde(default)]
    channels: Vec<i64>,
}

/// Replaces a rule's channel routing (checked by `check_rule`).
fn set_channels(db: &Connection, rule: i64, channels: &[i64]) -> ApiResult<()> {
    db.execute("DELETE FROM rule_channels WHERE rule_id = ?1", [rule])?;
    for c in channels {
        db.execute(
            "INSERT OR IGNORE INTO rule_channels (rule_id, channel_id) VALUES (?1, ?2)",
            params![rule, c],
        )?;
    }
    Ok(())
}

fn yes() -> bool {
    true
}

fn check_rule(db: &Connection, r: &RuleReq) -> ApiResult<()> {
    validate_name("alert rule", &r.name)?;
    if r.channels.len() > 20 {
        return Err(ApiError::unprocessable("at most 20 channels per rule"));
    }
    for c in &r.channels {
        if !db.query_row(
            "SELECT EXISTS (SELECT 1 FROM channels WHERE id = ?1)",
            [c],
            |x| x.get::<_, bool>(0),
        )? {
            return Err(ApiError::unprocessable(format!("no channel #{c}")));
        }
    }
    if !SEVERITIES.contains(&r.severity.as_str()) {
        return Err(ApiError::unprocessable(
            "severity is minor, major or critical",
        ));
    }
    if !(0..=86_400).contains(&r.for_secs) {
        return Err(ApiError::unprocessable("for_secs is 0–86400"));
    }
    if let Some(s) = r.server_id {
        let ok: bool = db.query_row(
            "SELECT EXISTS (SELECT 1 FROM servers WHERE id = ?1)",
            [s],
            |x| x.get(0),
        )?;
        if !ok {
            return Err(ApiError::unprocessable("no such server"));
        }
    }
    match r.kind.as_str() {
        "metric" => {
            if !matches!(
                r.metric.as_deref(),
                Some("cpu" | "memory" | "disk" | "swap" | "load1")
            ) {
                return Err(ApiError::unprocessable(
                    "metric is cpu, memory, disk, swap or load1",
                ));
            }
            if !matches!(r.op.as_deref(), Some(">" | "<")) {
                return Err(ApiError::unprocessable("op is \">\" or \"<\""));
            }
            if !r.threshold.is_some_and(f64::is_finite) {
                return Err(ApiError::unprocessable("threshold is a number"));
            }
        }
        "check" => {
            let ok: bool = db.query_row(
                "SELECT EXISTS (SELECT 1 FROM checks WHERE id = ?1)",
                [r.check_id.unwrap_or(0)],
                |x| x.get(0),
            )?;
            if !ok {
                return Err(ApiError::unprocessable("check_id names no check"));
            }
        }
        "agent_offline" => {}
        _ => {
            return Err(ApiError::unprocessable(
                "kind is metric, check or agent_offline",
            ));
        }
    }
    Ok(())
}

const RULE_COLS: &str = "r.id, r.name, r.kind, r.server_id, s.name, r.metric, r.op, r.threshold, r.for_secs, r.check_id,
    c.name, r.severity, r.open_incident, r.enabled, r.created_by, r.created_at,
    (SELECT count(*) FROM alerts WHERE rule_id = r.id AND status = 'firing'),
    (SELECT json_group_array(channel_id) FROM rule_channels WHERE rule_id = r.id)";

fn rule_row(r: &rusqlite::Row) -> rusqlite::Result<J> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?,
        "server": r.get::<_, Option<i64>>(3)?.map(|id| json!({"id": id, "name": r.get::<_, Option<String>>(4).ok().flatten()})),
        "metric": r.get::<_, Option<String>>(5)?, "op": r.get::<_, Option<String>>(6)?,
        "threshold": r.get::<_, Option<f64>>(7)?, "for_secs": r.get::<_, i64>(8)?,
        "check": r.get::<_, Option<i64>>(9)?.map(|id| json!({"id": id, "name": r.get::<_, Option<String>>(10).ok().flatten()})),
        "severity": r.get::<_, String>(11)?, "open_incident": r.get::<_, bool>(12)?, "enabled": r.get::<_, bool>(13)?,
        "created_by": r.get::<_, String>(14)?, "created_at": iso(r.get(15)?), "firing": r.get::<_, i64>(16)?,
        "channels": serde_json::from_str::<J>(&r.get::<_, String>(17)?).unwrap_or(J::Null),
    }))
}

fn load_rule(db: &Connection, id: i64) -> ApiResult<J> {
    db.query_row(
        &format!(
            "SELECT {RULE_COLS} FROM alert_rules r LEFT JOIN servers s ON s.id = r.server_id
             LEFT JOIN checks c ON c.id = r.check_id WHERE r.id = ?1"
        ),
        [id],
        rule_row,
    )
    .optional()?
    .ok_or_else(|| ApiError::not_found("alert rule"))
}

async fn list_rules(State(s): State<Shared>, a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    let scope = a.scope(&db)?;
    let items: Vec<J> = db
        .prepare(&format!(
            "SELECT {RULE_COLS} FROM alert_rules r LEFT JOIN servers s ON s.id = r.server_id
             LEFT JOIN checks c ON c.id = r.check_id WHERE r.server_id IS NULL OR {} ORDER BY r.name",
            super::server_in_scope("r.server_id", 1)
        ))?
        .query_map([&scope], rule_row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(json!({ "items": items })))
}

/// Rules are evaluated every 15 s under the database lock; this keeps a pass short.
const MAX_RULES: i64 = 500;

/// A rule that triggers an automation decides when that automation runs, so changing it is an admin decision.
/// A group-limited user manages only rules bound to one of their servers (not fleet-wide ones).
fn guard_scope(db: &Connection, a: &Auth, server: Option<i64>) -> ApiResult<()> {
    if a.scope(db)?.is_none() {
        return Ok(());
    }
    match server {
        Some(id) => a.see_server(db, id),
        None => Err(ApiError::forbidden(
            "a user limited to server groups can only manage alert rules on one of their servers",
        )),
    }
}

fn guard_automated(db: &Connection, a: &Auth, rule: i64) -> ApiResult<()> {
    let n: i64 = db.query_row(
        "SELECT count(*) FROM automations WHERE alert_rule_id = ?1",
        [rule],
        |r| r.get(0),
    )?;
    if n > 0 && a.role < Role::Admin {
        return Err(ApiError::forbidden(
            "an automation runs when this rule fires; changing or deleting it needs the admin role",
        ));
    }
    Ok(())
}

async fn create_rule(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<RuleReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Operator)?;
    let db = s.db();
    guard_scope(&db, &a, r.server_id)?;
    check_rule(&db, &r)?;
    let count: i64 = db.query_row("SELECT count(*) FROM alert_rules", [], |r| r.get(0))?;
    if count >= MAX_RULES {
        return Err(ApiError::unprocessable(format!(
            "at most {MAX_RULES} alert rules"
        )));
    }
    let now = store::now();
    db.execute(
        "INSERT INTO alert_rules (name, kind, server_id, metric, op, threshold, for_secs, check_id, severity, open_incident,
             enabled, created_by, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
        params![
            r.name, r.kind, r.server_id, r.metric, r.op, r.threshold, r.for_secs, r.check_id, r.severity,
            r.open_incident, r.enabled, a.username, now
        ],
    )
    .map_err(unique("alert rule", &r.name))?;
    let id = db.last_insert_rowid();
    set_channels(&db, id, &r.channels)?;
    let v = load_rule(&db, id)?;
    record(
        &db,
        &a,
        "alert_rule_create",
        format!("rule {}", r.name),
        Some(v.to_string()),
    );
    Ok((StatusCode::CREATED, Json(v)))
}

async fn update_rule(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<RuleReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let mut db = s.db();
    let cur = load_rule(&db, id)?;
    guard_scope(&db, &a, cur["server"]["id"].as_i64())?;
    guard_scope(&db, &a, r.server_id)?;
    guard_automated(&db, &a, id)?;
    check_rule(&db, &r)?;
    let tx = db.transaction()?;
    // A changed rule starts over: its firing alerts end now (told to the channels that announced them, before the
    // routing changes) and fire again if the new condition holds.
    let ending: Vec<J> = tx
        .prepare(
            "SELECT id, rule_name, subject, severity, message || ' (rule changed)', value, incident_id FROM alerts
             WHERE rule_id = ?1 AND status = 'firing'",
        )?
        .query_map([id], |x| {
            Ok(json!({
                "event": "resolved", "alert": x.get::<_, i64>(0)?, "rule": x.get::<_, String>(1)?,
                "subject": x.get::<_, String>(2)?, "severity": x.get::<_, String>(3)?,
                "message": x.get::<_, String>(4)?, "value": x.get::<_, Option<f64>>(5)?,
                "incident": x.get::<_, Option<i64>>(6)?, "at": iso(store::now()),
                "link": s.settings.public_url.as_deref().map(|l| format!("{}/alerts", l.trim_end_matches('/'))),
            }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for p in &ending {
        crate::notify::queue_alert(
            &tx,
            id,
            p["alert"].as_i64().unwrap_or_default(),
            "resolved",
            p,
        )?;
    }
    tx.execute(
        "UPDATE alerts SET status = 'resolved', resolved_at = ?1, message = message || ' (rule changed)'
         WHERE rule_id = ?2 AND status = 'firing'",
        params![store::now(), id],
    )?;
    tx.execute(
        "UPDATE alert_rules SET name = ?1, kind = ?2, server_id = ?3, metric = ?4, op = ?5, threshold = ?6, for_secs = ?7,
             check_id = ?8, severity = ?9, open_incident = ?10, enabled = ?11, updated_at = ?12 WHERE id = ?13",
        params![
            r.name, r.kind, r.server_id, r.metric, r.op, r.threshold, r.for_secs, r.check_id, r.severity,
            r.open_incident, r.enabled, store::now(), id
        ],
    )
    .map_err(unique("alert rule", &r.name))?;
    set_channels(&tx, id, &r.channels)?;
    tx.commit()?;
    let v = load_rule(&db, id)?;
    record(
        &db,
        &a,
        "alert_rule_update",
        format!("rule {}", r.name),
        Some(v.to_string()),
    );
    Ok(Json(v))
}

async fn delete_rule(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    a.require(Role::Operator)?;
    let db = s.db();
    let v = load_rule(&db, id)?;
    guard_scope(&db, &a, v["server"]["id"].as_i64())?;
    guard_automated(&db, &a, id)?;
    db.execute("DELETE FROM alert_rules WHERE id = ?1", [id])?;
    record(
        &db,
        &a,
        "alert_rule_delete",
        format!("rule {}", v["name"].as_str().unwrap_or("")),
        None,
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct AlertFilter {
    status: Option<String>,
    rule_id: Option<i64>,
    limit: Option<u32>,
    cursor: Option<i64>,
}

async fn list_alerts(State(s): State<Shared>, a: Auth, Q(f): Q<AlertFilter>) -> ApiResult<Json<J>> {
    let page = Page {
        limit: f.limit,
        cursor: f.cursor,
    };
    let limit = page.limit();
    let db = s.db();
    let items = db
        .prepare(&format!(
            "SELECT id, rule_id, rule_name, subject, server_id, severity, status, message, value, started_at, resolved_at, incident_id
             FROM alerts WHERE id < ?1 AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR rule_id = ?3)
               AND (server_id IS NULL OR {})
             ORDER BY id DESC LIMIT ?4",
            super::server_in_scope("server_id", 5)
        ))?
        .query_map(params![page.before(), f.status, f.rule_id, limit + 1, a.scope(&db)?], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                json!({
                    "id": r.get::<_, i64>(0)?, "rule": {"id": r.get::<_, i64>(1)?, "name": r.get::<_, String>(2)?},
                    "subject": r.get::<_, String>(3)?, "server_id": r.get::<_, Option<i64>>(4)?,
                    "severity": r.get::<_, String>(5)?, "status": r.get::<_, String>(6)?, "message": r.get::<_, String>(7)?,
                    "value": r.get::<_, Option<f64>>(8)?, "started_at": iso(r.get(9)?), "resolved_at": iso_opt(r.get(10)?),
                    "incident_id": r.get::<_, Option<i64>>(11)?,
                }),
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(paged(items, limit))
}

// ------------------------------------------------------------------------------------------------------- incidents

const INCIDENT_COLS: &str =
    "id, title, severity, status, summary, opened_by, created_at, acknowledged_at, acknowledged_by,
    resolved_at, resolved_by";

fn incident_row(r: &rusqlite::Row) -> rusqlite::Result<J> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "title": r.get::<_, String>(1)?, "severity": r.get::<_, String>(2)?,
        "status": r.get::<_, String>(3)?, "summary": r.get::<_, String>(4)?, "opened_by": r.get::<_, String>(5)?,
        "created_at": iso(r.get(6)?), "acknowledged_at": iso_opt(r.get(7)?), "acknowledged_by": r.get::<_, Option<String>>(8)?,
        "resolved_at": iso_opt(r.get(9)?), "resolved_by": r.get::<_, Option<String>>(10)?,
    }))
}

/// `scope`: a group-limited user sees the incident, but only the alerts and executions of their servers in it.
fn load_incident(db: &Connection, id: i64, scope: Option<&str>) -> ApiResult<J> {
    let mut v = db
        .query_row(
            &format!("SELECT {INCIDENT_COLS} FROM incidents WHERE id = ?1"),
            [id],
            incident_row,
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("incident"))?;
    let list = |sql: &str, f: fn(&rusqlite::Row) -> rusqlite::Result<J>| -> rusqlite::Result<J> {
        Ok(J::Array(
            db.prepare(sql)?
                .query_map([id], f)?
                .collect::<rusqlite::Result<_>>()?,
        ))
    };
    // Execution and alert events name a server: a group-limited user sees only those of their servers.
    v["timeline"] = J::Array(
        db.prepare(&format!(
            "SELECT at, actor, kind, message, ref_id FROM incident_events WHERE incident_id = ?1
               AND (?2 IS NULL OR kind NOT IN ('execution', 'alert', 'severity')
                 OR (kind = 'execution' AND ref_id IN (SELECT id FROM executions WHERE {0}))
                 OR (kind IN ('alert', 'severity') AND ref_id IN (SELECT id FROM alerts WHERE {0})))
             ORDER BY id",
            super::server_in_scope("server_id", 2)
        ))?
        .query_map(params![id, scope], |r| {
            Ok(
                json!({"at": iso(r.get(0)?), "actor": r.get::<_, Option<String>>(1)?, "kind": r.get::<_, String>(2)?,
                "message": r.get::<_, String>(3)?, "ref_id": r.get::<_, Option<i64>>(4)?}),
            )
        })?
        .collect::<rusqlite::Result<_>>()?,
    );
    v["resources"] = list(
        "SELECT r.id, r.name, r.kind FROM incident_resources ir JOIN resources r ON r.id = ir.resource_id
         WHERE ir.incident_id = ?1 ORDER BY r.name",
        |r| Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?})),
    )?;
    let scoped = |sql: &str, f: fn(&rusqlite::Row) -> rusqlite::Result<J>| -> rusqlite::Result<J> {
        Ok(J::Array(
            db.prepare(&format!(
                "{sql} AND {} ORDER BY id",
                super::server_in_scope("server_id", 2)
            ))?
            .query_map(params![id, scope], f)?
            .collect::<rusqlite::Result<_>>()?,
        ))
    };
    v["alerts"] = scoped(
        "SELECT id, rule_name, subject, status, message FROM alerts WHERE incident_id = ?1",
        |r| {
            Ok(
                json!({"id": r.get::<_, i64>(0)?, "rule": r.get::<_, String>(1)?, "subject": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?, "message": r.get::<_, String>(4)?}),
            )
        },
    )?;
    v["executions"] = scoped(
        "SELECT id, server_name, summary, status FROM executions WHERE incident_id = ?1",
        |r| {
            Ok(
                json!({"id": r.get::<_, i64>(0)?, "server": r.get::<_, String>(1)?, "summary": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?}),
            )
        },
    )?;
    v["runs"] = list(
        "SELECT id, procedure_name, version, status FROM runs WHERE incident_id = ?1 ORDER BY id",
        |r| {
            Ok(
                json!({"id": r.get::<_, i64>(0)?, "procedure": r.get::<_, String>(1)?, "version": r.get::<_, i64>(2)?,
                "status": r.get::<_, String>(3)?}),
            )
        },
    )?;
    Ok(v)
}

#[derive(Deserialize, Default)]
struct IncidentFilter {
    status: Option<String>,
    limit: Option<u32>,
    cursor: Option<i64>,
}

async fn list_incidents(
    State(s): State<Shared>,
    _a: Auth,
    Q(f): Q<IncidentFilter>,
) -> ApiResult<Json<J>> {
    let page = Page {
        limit: f.limit,
        cursor: f.cursor,
    };
    let limit = page.limit();
    let db = s.db();
    // "active" = open or acknowledged.
    let items = db
        .prepare(&format!(
            "SELECT {INCIDENT_COLS} FROM incidents WHERE id < ?1
               AND (?2 IS NULL OR status = ?2 OR (?2 = 'active' AND status <> 'resolved')) ORDER BY id DESC LIMIT ?3"
        ))?
        .query_map(params![page.before(), f.status, limit + 1], |r| Ok((r.get::<_, i64>(0)?, incident_row(r)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(paged(items, limit))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncidentReq {
    title: String,
    severity: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    resource_ids: Vec<i64>,
}

async fn create_incident(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<IncidentReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Operator)?;
    let title = r.title.trim();
    if title.is_empty() || title.chars().count() > 200 {
        return Err(ApiError::unprocessable("a title is 1–200 characters"));
    }
    if !SEVERITIES.contains(&r.severity.as_str()) {
        return Err(ApiError::unprocessable(
            "severity is minor, major or critical",
        ));
    }
    let db = s.db();
    let id = alerting::open_incident(
        &db,
        title,
        &r.severity,
        &a.username,
        &r.summary.chars().take(4000).collect::<String>(),
        None,
    )?;
    for rid in r.resource_ids {
        db.execute(
            "INSERT OR IGNORE INTO incident_resources (incident_id, resource_id) SELECT ?1, id FROM resources WHERE id = ?2",
            params![id, rid],
        )?;
    }
    record(
        &db,
        &a,
        "incident_open",
        format!("incident #{id}"),
        Some(title.to_string()),
    );
    Ok((
        StatusCode::CREATED,
        Json(load_incident(&db, id, a.scope(&db)?.as_deref())?),
    ))
}

async fn get_incident(State(s): State<Shared>, a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    let db = s.db();
    Ok(Json(load_incident(&db, id, a.scope(&db)?.as_deref())?))
}

#[derive(Deserialize)]
struct StatusReq {
    status: String,
}

async fn set_status(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<StatusReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    let cur = load_incident(&db, id, a.scope(&db)?.as_deref())?;
    let now = store::now();
    let sql = match r.status.as_str() {
        "acknowledged" => {
            "UPDATE incidents SET status = 'acknowledged', acknowledged_at = ?1, acknowledged_by = ?2 WHERE id = ?3"
        }
        "resolved" => {
            "UPDATE incidents SET status = 'resolved', resolved_at = ?1, resolved_by = ?2 WHERE id = ?3"
        }
        "open" => {
            "UPDATE incidents SET status = 'open', resolved_at = NULL, resolved_by = NULL WHERE id = ?3"
        }
        _ => {
            return Err(ApiError::unprocessable(
                "status is open, acknowledged or resolved",
            ));
        }
    };
    if cur["status"] == r.status.as_str() {
        return Err(ApiError::conflict(format!(
            "the incident is already {}",
            r.status
        )));
    }
    db.execute(sql, params![now, a.username, id])?;
    store::incident_event(
        &db,
        id,
        Some(&a.username),
        "status",
        &format!("{} → {}", cur["status"].as_str().unwrap_or(""), r.status),
        None,
    );
    record(
        &db,
        &a,
        "incident_status",
        format!("incident #{id}"),
        Some(r.status),
    );
    Ok(Json(load_incident(&db, id, a.scope(&db)?.as_deref())?))
}

#[derive(Deserialize)]
struct NoteReq {
    message: String,
}

async fn add_note(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<NoteReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Operator)?;
    let m = r.message.trim();
    if m.is_empty() || m.chars().count() > 4000 {
        return Err(ApiError::unprocessable("a note is 1–4000 characters"));
    }
    let db = s.db();
    load_incident(&db, id, a.scope(&db)?.as_deref())?;
    store::incident_event(&db, id, Some(&a.username), "note", m, None);
    Ok((
        StatusCode::CREATED,
        Json(load_incident(&db, id, a.scope(&db)?.as_deref())?),
    ))
}

// ------------------------------------------------------------------------------------------------------- resources

const KINDS: [&str; 6] = [
    "application",
    "database",
    "cache",
    "worker",
    "external",
    "service",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceReq {
    name: String,
    kind: String,
    server_id: Option<i64>,
    unit: Option<String>,
    #[serde(default)]
    description: String,
}

fn check_resource(db: &Connection, r: &ResourceReq) -> ApiResult<()> {
    validate_name("resource", &r.name)?;
    if !KINDS.contains(&r.kind.as_str()) {
        return Err(ApiError::unprocessable(format!(
            "kind is one of {}",
            KINDS.join(", ")
        )));
    }
    if let Some(u) = &r.unit {
        opspilot_core::actions::validate("service.status", &json!({ "unit": u }))
            .map_err(ApiError::unprocessable)?;
        if r.server_id.is_none() {
            return Err(ApiError::unprocessable(
                "a unit needs the server it runs on",
            ));
        }
    }
    if let Some(s) = r.server_id {
        let ok: bool = db.query_row(
            "SELECT EXISTS (SELECT 1 FROM servers WHERE id = ?1)",
            [s],
            |x| x.get(0),
        )?;
        if !ok {
            return Err(ApiError::unprocessable("no such server"));
        }
    }
    Ok(())
}

fn resources_json(db: &Connection) -> rusqlite::Result<J> {
    let mut deps: std::collections::HashMap<i64, Vec<J>> = std::collections::HashMap::new();
    for row in db
        .prepare(
            "SELECT d.resource_id, d.depends_on, r.name, d.source, d.note FROM dependencies d
             JOIN resources r ON r.id = d.depends_on ORDER BY r.name",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                json!({"id": r.get::<_, i64>(1)?, "name": r.get::<_, String>(2)?, "source": r.get::<_, String>(3)?,
                    "note": r.get::<_, String>(4)?}),
            ))
        })?
    {
        let (from, to) = row?;
        deps.entry(from).or_default().push(to);
    }
    let health = graph::health(db, store::now())?;
    let items: Vec<J> = db
        .prepare(
            "SELECT r.id, r.name, r.kind, r.server_id, s.name, r.unit, r.description,
                    (SELECT count(*) FROM dependencies WHERE depends_on = r.id)
             FROM resources r LEFT JOIN servers s ON s.id = r.server_id ORDER BY r.name",
        )?
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            Ok(json!({
                "id": id, "name": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?,
                "server": r.get::<_, Option<i64>>(3)?.map(|sid| json!({"id": sid, "name": r.get::<_, Option<String>>(4).ok().flatten()})),
                "unit": r.get::<_, Option<String>>(5)?, "description": r.get::<_, String>(6)?,
                "dependents": r.get::<_, i64>(7)?, "depends_on": deps.get(&id).cloned().unwrap_or_default(),
                "health": health.get(&id).map(|(s, why)| json!({"status": s, "reason": why})),
            }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(json!({ "items": items }))
}

async fn list_resources(State(s): State<Shared>, _a: Auth) -> ApiResult<Json<J>> {
    Ok(Json(resources_json(&s.db())?))
}

/// A resource bound to a server changes the impact shown before actions on that server: a group-limited user may
/// bind, change or remove resources only on their own servers (their current server and the new one).
fn guard_resource(
    db: &Connection,
    a: &Auth,
    id: Option<i64>,
    server: Option<i64>,
) -> ApiResult<()> {
    let cur: Option<i64> = match id {
        Some(id) => db
            .query_row("SELECT server_id FROM resources WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| ApiError::not_found("resource"))?,
        None => None,
    };
    for s in [cur, server].into_iter().flatten() {
        a.see_server(db, s)?;
    }
    Ok(())
}

async fn create_resource(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<ResourceReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Operator)?;
    let db = s.db();
    guard_resource(&db, &a, None, r.server_id)?;
    check_resource(&db, &r)?;
    let now = store::now();
    db.execute(
        "INSERT INTO resources (name, kind, server_id, unit, description, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
        params![r.name, r.kind, r.server_id, r.unit, r.description.chars().take(1000).collect::<String>(), now],
    )
    .map_err(unique("resource", &r.name))?;
    let id = db.last_insert_rowid();
    record(
        &db,
        &a,
        "resource_create",
        format!("resource {}", r.name),
        None,
    );
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn update_resource(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<ResourceReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    guard_resource(&db, &a, Some(id), r.server_id)?;
    check_resource(&db, &r)?;
    let n = db
        .execute(
            "UPDATE resources SET name = ?1, kind = ?2, server_id = ?3, unit = ?4, description = ?5, updated_at = ?6 WHERE id = ?7",
            params![r.name, r.kind, r.server_id, r.unit, r.description.chars().take(1000).collect::<String>(), store::now(), id],
        )
        .map_err(unique("resource", &r.name))?;
    if n == 0 {
        return Err(ApiError::not_found("resource"));
    }
    record(
        &db,
        &a,
        "resource_update",
        format!("resource {}", r.name),
        None,
    );
    Ok(Json(json!({ "id": id })))
}

async fn delete_resource(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    a.require(Role::Operator)?;
    let db = s.db();
    guard_resource(&db, &a, Some(id), None)?;
    let name: String = db
        .query_row("SELECT name FROM resources WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| ApiError::not_found("resource"))?;
    db.execute("DELETE FROM resources WHERE id = ?1", [id])?;
    record(
        &db,
        &a,
        "resource_delete",
        format!("resource {name}"),
        Some("its dependency edges were removed".into()),
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EdgeReq {
    resource_id: i64,
    depends_on: i64,
    #[serde(default)]
    note: String,
}

async fn add_dependency(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<EdgeReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Operator)?;
    let db = s.db();
    let name = |id: i64| -> ApiResult<String> {
        db.query_row("SELECT name FROM resources WHERE id = ?1", [id], |x| {
            x.get(0)
        })
        .optional()?
        .ok_or_else(|| ApiError::unprocessable(format!("no resource #{id}")))
    };
    let (from, to) = (name(r.resource_id)?, name(r.depends_on)?);
    guard_resource(&db, &a, Some(r.resource_id), None)?;
    guard_resource(&db, &a, Some(r.depends_on), None)?;
    if r.resource_id == r.depends_on || graph::creates_cycle(&db, r.resource_id, r.depends_on)? {
        return Err(ApiError::unprocessable(format!(
            "{from} → {to} would close a cycle; dependencies form a directed acyclic graph"
        )));
    }
    db.execute(
        "INSERT INTO dependencies (resource_id, depends_on, note, created_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (resource_id, depends_on) DO UPDATE SET note = excluded.note",
        params![r.resource_id, r.depends_on, r.note.chars().take(500).collect::<String>(), store::now()],
    )?;
    record(&db, &a, "dependency_add", format!("{from} → {to}"), None);
    Ok((StatusCode::CREATED, Json(resources_json(&db)?)))
}

async fn remove_dependency(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<EdgeReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    // Edges go with their resources (ON DELETE CASCADE), so both still exist.
    guard_resource(&db, &a, Some(r.resource_id), None)?;
    guard_resource(&db, &a, Some(r.depends_on), None)?;
    let n = db.execute(
        "DELETE FROM dependencies WHERE resource_id = ?1 AND depends_on = ?2",
        params![r.resource_id, r.depends_on],
    )?;
    if n == 0 {
        return Err(ApiError::not_found("dependency"));
    }
    record(
        &db,
        &a,
        "dependency_remove",
        format!("#{} → #{}", r.resource_id, r.depends_on),
        None,
    );
    Ok(Json(resources_json(&db)?))
}
