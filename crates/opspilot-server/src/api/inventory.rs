//! Inventory: groups, servers, enrollment tokens, agent revocation and metric history (FR-10…13, FR-20).

use super::{ApiError, ApiResult, Auth, Body, Q, Role, Shared, confirmed};
use crate::crypto;
use crate::engine;
use crate::store::{self, Audit, audit, iso, iso_opt};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Map, Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/groups", get(list_groups).post(create_group))
        .route(
            "/groups/{id}",
            axum::routing::patch(update_group).delete(delete_group),
        )
        .route("/servers", get(list_servers).post(create_server))
        .route(
            "/servers/{id}",
            get(get_server).patch(update_server).delete(delete_server),
        )
        .route("/servers/{id}/enrollment", post(create_enrollment))
        .route("/servers/{id}/revoke", post(revoke_agent))
        .route("/servers/{id}/rotate-key", post(rotate_key))
        .route("/servers/{id}/metrics", get(metrics))
}

/// Enrollment tokens are valid this long.
const ENROLL_TTL_SECS: i64 = 15 * 60;

pub fn validate_name(what: &str, n: &str) -> ApiResult<()> {
    let ok = (1..=64).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !n.starts_with(['-', '.']);
    if ok {
        Ok(())
    } else {
        let a = if what.starts_with(['a', 'e', 'i', 'o', 'u']) {
            "an"
        } else {
            "a"
        };
        Err(ApiError::bad_request(format!(
            "{a} {what} name is 1–64 letters, digits, '.', '_' or '-', not starting with '-' or '.'"
        )))
    }
}

fn validate_labels(l: &Map<String, J>) -> ApiResult<()> {
    if l.len() > 20 {
        return Err(ApiError::bad_request("at most 20 labels"));
    }
    for (k, v) in l {
        validate_name("label", k)?;
        if !v
            .as_str()
            .is_some_and(|s| s.chars().count() <= 128 && !s.chars().any(char::is_control))
        {
            return Err(ApiError::bad_request(format!(
                "label {k}: the value must be a string of at most 128 characters"
            )));
        }
    }
    Ok(())
}

fn unique_violation<T>(r: rusqlite::Result<T>, what: &str, name: &str) -> ApiResult<T> {
    match r {
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Err(ApiError::conflict(format!(
                "a {what} named {name:?} exists"
            )))
        }
        other => Ok(other?),
    }
}

// ---------------------------------------------------------------------------------------------------------- groups

async fn list_groups(State(s): State<Shared>, _a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    let mut st = db.prepare(
        "SELECT g.id, g.name, g.description, (SELECT count(*) FROM servers WHERE group_id = g.id) FROM groups g ORDER BY g.name",
    )?;
    let items = st
        .query_map([], |r| {
            Ok(
                json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                       "description": r.get::<_, String>(2)?, "servers": r.get::<_, i64>(3)? }),
            )
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct GroupReq {
    name: Option<String>,
    description: Option<String>,
}

async fn create_group(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<GroupReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Admin)?;
    let name = r.name.unwrap_or_default();
    validate_name("group", &name)?;
    let db = s.db();
    unique_violation(
        db.execute(
            "INSERT INTO groups (name, description, created_at) VALUES (?1, ?2, ?3)",
            params![name, r.description.unwrap_or_default(), store::now()],
        ),
        "group",
        &name,
    )?;
    let id = db.last_insert_rowid();
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "group_create",
            target: Some(format!("group {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    Ok((StatusCode::CREATED, Json(json!({ "id": id, "name": name }))))
}

async fn update_group(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<GroupReq>,
) -> ApiResult<StatusCode> {
    a.require(Role::Admin)?;
    if let Some(n) = &r.name {
        validate_name("group", n)?;
    }
    let db = s.db();
    let n = unique_violation(
        db.execute(
            "UPDATE groups SET name = coalesce(?1, name), description = coalesce(?2, description) WHERE id = ?3",
            params![r.name, r.description, id],
        ),
        "group",
        r.name.as_deref().unwrap_or(""),
    )?;
    if n == 0 {
        return Err(ApiError::not_found("group"));
    }
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "group_update",
            target: Some(format!("group #{id}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_group(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    a.require(Role::Admin)?;
    let db = s.db();
    let name: String = db
        .query_row(
            "DELETE FROM groups WHERE id = ?1 RETURNING name",
            [id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("group"))?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "group_delete",
            target: Some(format!("group {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some("its servers are now ungrouped".into()),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------------------- servers

const SERVER_COLS: &str = "s.id, s.name, s.description, s.group_id, g.name, s.labels, s.created_at, s.agent_id IS NOT NULL,
    s.revoked_at, s.last_seen, s.hostname, s.os, s.kernel, s.arch, s.agent_version, s.protocol, s.enrolled_at,
    s.capabilities, s.services, s.last_metrics, s.agent_id, s.rotate_requested_at, s.key_rotated_at,
    (SELECT value FROM meta WHERE key = 'policy.min_agent_version')";

fn parse_json(t: Option<String>) -> J {
    t.and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(J::Null)
}

fn server_json(r: &rusqlite::Row, detail: bool) -> rusqlite::Result<J> {
    let now = store::now();
    let enrolled: bool = r.get(7)?;
    let revoked: Option<i64> = r.get(8)?;
    let last_seen: Option<i64> = r.get(9)?;
    let services = parse_json(r.get(18)?);
    let failed_services = services
        .as_array()
        .map_or(0, |a| a.iter().filter(|s| s["state"] == "failed").count());
    let mut v = json!({
        "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "description": r.get::<_, String>(2)?,
        "group": r.get::<_, Option<i64>>(3)?.map(|id| json!({ "id": id, "name": r.get::<_, Option<String>>(4).ok().flatten() })),
        "labels": parse_json(r.get(5)?), "created_at": iso(r.get(6)?),
        "agent": {
            "status": engine::agent_status(enrolled, revoked.is_some(), last_seen, now),
            "id": r.get::<_, Option<String>>(20)?,
            "last_seen": iso_opt(last_seen), "seconds_since_seen": last_seen.map(|t| now - t),
            "hostname": r.get::<_, Option<String>>(10)?, "os": r.get::<_, Option<String>>(11)?,
            "kernel": r.get::<_, Option<String>>(12)?, "arch": r.get::<_, Option<String>>(13)?,
            "version": r.get::<_, Option<String>>(14)?,
            "outdated": enrolled && crate::controls::outdated(r.get::<_, Option<String>>(14)?.as_deref(), r.get::<_, Option<String>>(23)?.as_deref()),
            "protocol": r.get::<_, Option<i64>>(15)?,
            "enrolled_at": iso_opt(r.get(16)?), "revoked_at": iso_opt(revoked),
            "key_rotation_requested_at": iso_opt(r.get(21)?), "key_rotated_at": iso_opt(r.get(22)?),
        },
        "metrics": parse_json(r.get(19)?),
        "failed_services": failed_services,
    });
    if detail {
        v["capabilities"] = parse_json(r.get(17)?);
        v["services"] = services;
    }
    Ok(v)
}

#[derive(Deserialize, Default)]
struct ServerFilter {
    group_id: Option<i64>,
    q: Option<String>,
}

async fn list_servers(
    State(s): State<Shared>,
    a: Auth,
    Q(f): Q<ServerFilter>,
) -> ApiResult<Json<J>> {
    let db = s.db();
    let mut st = db.prepare(&format!(
        "SELECT {SERVER_COLS} FROM servers s LEFT JOIN groups g ON g.id = s.group_id
         WHERE (?1 IS NULL OR s.group_id = ?1) AND (?2 IS NULL OR s.name LIKE '%' || ?2 || '%' OR s.hostname LIKE '%' || ?2 || '%')
           AND {}
         ORDER BY s.name",
        super::server_in_scope("s.id", 3)
    ))?;
    let items = st
        .query_map(params![f.group_id, f.q, a.scope(&db)?], |r| {
            server_json(r, false)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "items": items })))
}

pub fn load_server(db: &rusqlite::Connection, id: i64) -> ApiResult<J> {
    db.query_row(
        &format!("SELECT {SERVER_COLS} FROM servers s LEFT JOIN groups g ON g.id = s.group_id WHERE s.id = ?1"),
        [id],
        |r| server_json(r, true),
    )
    .optional()?
    .ok_or_else(|| ApiError::not_found("server"))
}

async fn get_server(State(s): State<Shared>, a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    let db = s.db();
    a.see_server(&db, id)?;
    Ok(Json(load_server(&db, id)?))
}

#[derive(Deserialize)]
struct ServerReq {
    name: Option<String>,
    description: Option<String>,
    /// null clears the group (on update).
    #[serde(default, deserialize_with = "double_option")]
    group_id: Option<Option<i64>>,
    labels: Option<Map<String, J>>,
}

/// Distinguishes an absent field (None) from an explicit null (Some(None)).
fn double_option<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::<i64>::deserialize(d).map(Some)
}

fn check_group(db: &rusqlite::Connection, g: Option<i64>) -> ApiResult<()> {
    if let Some(g) = g
        && db
            .query_row("SELECT 1 FROM groups WHERE id = ?1", [g], |_| Ok(()))
            .optional()?
            .is_none()
    {
        return Err(ApiError::bad_request(format!("group {g} does not exist")));
    }
    Ok(())
}

async fn create_server(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<ServerReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Admin)?;
    let name = r.name.clone().unwrap_or_default();
    validate_name("server", &name)?;
    let labels = r.labels.clone().unwrap_or_default();
    validate_labels(&labels)?;
    let description = r.description.clone().unwrap_or_default();
    if description.chars().count() > 500 {
        return Err(ApiError::bad_request(
            "the description has at most 500 characters",
        ));
    }
    let db = s.db();
    let group = r.group_id.flatten();
    check_group(&db, group)?;
    let now = store::now();
    unique_violation(
        db.execute(
            "INSERT INTO servers (name, description, group_id, labels, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![name, description, group, J::Object(labels).to_string(), now],
        ),
        "server",
        &name,
    )?;
    let id = db.last_insert_rowid();
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "server_create",
            target: Some(format!("server {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    Ok((StatusCode::CREATED, Json(load_server(&db, id)?)))
}

async fn update_server(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<ServerReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    if let Some(n) = &r.name {
        validate_name("server", n)?;
    }
    if let Some(l) = &r.labels {
        validate_labels(l)?;
    }
    if r.description
        .as_ref()
        .is_some_and(|d| d.chars().count() > 500)
    {
        return Err(ApiError::bad_request(
            "the description has at most 500 characters",
        ));
    }
    let db = s.db();
    if let Some(g) = r.group_id {
        check_group(&db, g)?;
    }
    let n = unique_violation(
        db.execute(
            "UPDATE servers SET name = coalesce(?1, name), description = coalesce(?2, description),
                 group_id = CASE WHEN ?3 THEN ?4 ELSE group_id END, labels = coalesce(?5, labels), updated_at = ?6
             WHERE id = ?7",
            params![
                r.name,
                r.description,
                r.group_id.is_some(),
                r.group_id.flatten(),
                r.labels.map(|l| J::Object(l).to_string()),
                store::now(),
                id
            ],
        ),
        "server",
        r.name.as_deref().unwrap_or(""),
    )?;
    if n == 0 {
        return Err(ApiError::not_found("server"));
    }
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "server_update",
            target: Some(format!("server #{id}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    Ok(Json(load_server(&db, id)?))
}

#[derive(Deserialize, Default)]
struct ConfirmReq {
    confirm: Option<String>,
}

fn server_name(db: &rusqlite::Connection, id: i64) -> ApiResult<String> {
    db.query_row("SELECT name FROM servers WHERE id = ?1", [id], |r| r.get(0))
        .optional()?
        .ok_or_else(|| ApiError::not_found("server"))
}

async fn delete_server(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<ConfirmReq>,
) -> ApiResult<StatusCode> {
    a.require(Role::Admin)?;
    let db = s.db();
    let name = server_name(&db, id)?;
    confirmed(&r.confirm, &name)?;
    let now = store::now();
    db.execute(
        "UPDATE executions SET status = 'cancelled', finished_at = ?1, error = 'the server was deleted'
         WHERE server_id = ?2 AND status = 'queued'",
        params![now, id],
    )?;
    db.execute("DELETE FROM servers WHERE id = ?1", [id])?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "server_delete",
            target: Some(format!("server {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some("agent key removed; execution history kept".into()),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn create_enrollment(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Admin)?;
    let db = s.db();
    let name = server_name(&db, id)?;
    let token = format!("ope_{}", crypto::token());
    let now = store::now();
    // A new token replaces any unused one for this server.
    db.execute(
        "DELETE FROM enrollment_tokens WHERE server_id = ?1 AND used_at IS NULL",
        [id],
    )?;
    db.execute(
        "INSERT INTO enrollment_tokens (token_hash, server_id, created_by, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![crypto::token_hash(&token), id, a.username, now, now + ENROLL_TTL_SECS],
    )?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "enrollment_token_create",
            target: Some(format!("server {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!(
                "valid {} minutes, single use",
                ENROLL_TTL_SECS / 60
            )),
        },
    );
    let url = s
        .settings
        .public_url
        .clone()
        .unwrap_or_else(|| format!("http://{}", s.settings.bind));
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "token": token, "expires_at": iso(now + ENROLL_TTL_SECS), "control_plane_url": url,
            "command": format!("sudo -u opspilot opspilot-agent enroll --url {url} --token {token}"),
        })),
    ))
}

/// Asks the server's agent to replace its key at its next heartbeat (3.0). The old key stays valid until the agent
/// sends its new public key, signed with the old one.
async fn rotate_key(State(s): State<Shared>, a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    let db = s.db();
    let name = server_name(&db, id)?;
    let n = db.execute(
        "UPDATE servers SET rotate_requested_at = ?1 WHERE id = ?2 AND agent_id IS NOT NULL AND revoked_at IS NULL",
        params![store::now(), id],
    )?;
    if n == 0 {
        return Err(ApiError::conflict("this server has no active agent"));
    }
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "agent_key_rotation_requested",
            target: Some(format!("server {name}")),
            outcome: "pending",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    Ok(Json(load_server(&db, id)?))
}

async fn revoke_agent(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<ConfirmReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    let db = s.db();
    let name = server_name(&db, id)?;
    confirmed(&r.confirm, &name)?;
    let now = store::now();
    let agent: Option<String> = db.query_row(
        "UPDATE servers SET revoked_at = ?1 WHERE id = ?2 AND agent_id IS NOT NULL AND revoked_at IS NULL RETURNING agent_id",
        params![now, id],
        |r| r.get(0),
    ).optional()?;
    let Some(agent) = agent else {
        return Err(ApiError::conflict("this server has no active agent"));
    };
    let cancelled = db.execute(
        "UPDATE executions SET status = 'cancelled', finished_at = ?1, error = 'the agent was revoked' WHERE agent_id = ?2 AND status = 'queued'",
        params![now, agent],
    )?;
    db.execute(
        "DELETE FROM enrollment_tokens WHERE server_id = ?1 AND used_at IS NULL",
        [id],
    )?;
    s.dispatch.wake(&agent);
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "agent_revoke",
            target: Some(format!("server {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!(
                "agent {agent}; {cancelled} queued job(s) cancelled"
            )),
        },
    );
    Ok(Json(load_server(&db, id)?))
}

#[derive(Deserialize)]
struct RangeQ {
    range: Option<String>,
}

/// (seconds back, bucket seconds, from rollups)
pub fn range_plan(r: &str) -> Option<(i64, i64, bool)> {
    Some(match r {
        "1h" => (3600, 15, false),
        "6h" => (6 * 3600, 60, false),
        "24h" => (86_400, 300, false),
        "7d" => (7 * 86_400, 1800, true),
        "30d" => (30 * 86_400, 7200, true),
        _ => return None,
    })
}

async fn metrics(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Q(q): Q<RangeQ>,
) -> ApiResult<Json<J>> {
    let range = q.range.unwrap_or_else(|| "1h".into());
    let (back, bucket, rolled) = range_plan(&range)
        .ok_or_else(|| ApiError::bad_request("range is one of 1h, 6h, 24h, 7d, 30d"))?;
    let db = s.db();
    server_name(&db, id)?;
    a.see_server(&db, id)?;
    let now = store::now();
    let (table, cpu_max) = if rolled {
        ("metrics_5m", "max(cpu_max)")
    } else {
        ("metrics", "max(cpu)")
    };
    let mut st = db.prepare(&format!(
        "SELECT at / ?3 * ?3 AS b, avg(cpu), {cpu_max}, avg(mem_used), max(mem_total), avg(swap_used), max(swap_total),
                avg(load1), avg(net_rx), avg(net_tx), avg(disk_used), max(disk_total)
         FROM {table} WHERE server_id = ?1 AND at >= ?2 GROUP BY b ORDER BY b"
    ))?;
    let points = st
        .query_map(params![id, now - back, bucket], |r| {
            let mem_total: f64 = r.get::<_, f64>(4)?.max(1.0);
            let disk_total: f64 = r.get::<_, f64>(11)?.max(1.0);
            Ok(json!({
                "t": r.get::<_, i64>(0)?, "cpu": r.get::<_, f64>(1)?, "cpu_max": r.get::<_, f64>(2)?,
                "mem_pct": 100.0 * r.get::<_, f64>(3)? / mem_total, "swap_used": r.get::<_, f64>(5)?,
                "swap_total": r.get::<_, f64>(6)?, "load1": r.get::<_, f64>(7)?,
                "net_rx": r.get::<_, f64>(8)?, "net_tx": r.get::<_, f64>(9)?,
                "disk_pct": 100.0 * r.get::<_, f64>(10)? / disk_total,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(
        json!({ "range": range, "bucket_secs": bucket, "from": iso(now - back), "to": iso(now), "points": points }),
    ))
}
