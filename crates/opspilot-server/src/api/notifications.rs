//! Notification channels (admin) and maintenance windows (operator), 3.0.

use super::incidents::{record, unique};
use super::inventory::validate_name;
use super::{ApiError, ApiResult, Auth, Body, Role, Shared};
use crate::store::{self, iso};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/channels", get(list_channels).post(create_channel))
        .route("/channels/{id}", put(update_channel).delete(delete_channel))
        .route("/channels/{id}/test", post(test_channel))
        .route("/notifications", get(list_notifications))
        .route(
            "/maintenance",
            get(list_maintenance).post(create_maintenance),
        )
        .route("/maintenance/{id}", axum::routing::delete(end_maintenance))
}

const KINDS: [&str; 4] = ["webhook", "slack", "discord", "ntfy"];

/// `scheme://host/…`: enough to recognise a channel without showing the secret part of its URL.
fn hint(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    format!("{scheme}://{host}/…")
}

fn check_url(url: &str) -> ApiResult<()> {
    let ok = (url.starts_with("https://") || url.starts_with("http://"))
        && url.len() <= 2000
        && !url.chars().any(char::is_whitespace)
        && crate::engine::target_host_port("http", url).is_some();
    if ok {
        Ok(())
    } else {
        Err(ApiError::unprocessable(
            "the URL must be an http:// or https:// URL with a host, at most 2000 characters",
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelReq {
    name: Option<String>,
    kind: Option<String>,
    url: Option<String>,
    min_severity: Option<String>,
    enabled: Option<bool>,
}

const CHANNEL_COLS: &str = "c.id, c.name, c.kind, c.url_hint, c.min_severity, c.enabled, c.created_by, c.created_at,
    (SELECT count(*) FROM rule_channels WHERE channel_id = c.id),
    (SELECT max(sent_at) FROM notifications WHERE channel_id = c.id),
    (SELECT count(*) FROM notifications WHERE channel_id = c.id AND status = 'failed' AND created_at > ?1)";

fn channel_row(r: &rusqlite::Row) -> rusqlite::Result<J> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?,
        "url_hint": r.get::<_, String>(3)?, "min_severity": r.get::<_, String>(4)?, "enabled": r.get::<_, bool>(5)?,
        "created_by": r.get::<_, String>(6)?, "created_at": iso(r.get(7)?), "rules": r.get::<_, i64>(8)?,
        "last_sent_at": store::iso_opt(r.get(9)?), "failed_last_day": r.get::<_, i64>(10)?,
    }))
}

fn load_channel(db: &Connection, id: i64) -> ApiResult<J> {
    db.query_row(
        &format!("SELECT {CHANNEL_COLS} FROM channels c WHERE c.id = ?2"),
        params![store::now() - 86_400, id],
        channel_row,
    )
    .optional()?
    .ok_or_else(|| ApiError::not_found("channel"))
}

async fn list_channels(State(s): State<Shared>, a: Auth) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    let items: Vec<J> = db
        .prepare(&format!(
            "SELECT {CHANNEL_COLS} FROM channels c ORDER BY c.name"
        ))?
        .query_map([store::now() - 86_400], channel_row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(json!({ "items": items })))
}

async fn create_channel(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<ChannelReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Admin)?;
    let (Some(name), Some(kind), Some(url)) = (&r.name, &r.kind, &r.url) else {
        return Err(ApiError::unprocessable("name, kind and url are required"));
    };
    validate_name("channel", name)?;
    if !KINDS.contains(&kind.as_str()) {
        return Err(ApiError::unprocessable(
            "kind is webhook, slack, discord or ntfy",
        ));
    }
    check_url(url)?;
    let min = r.min_severity.as_deref().unwrap_or("minor");
    if !["minor", "major", "critical"].contains(&min) {
        return Err(ApiError::unprocessable(
            "min_severity is minor, major or critical",
        ));
    }
    let db = s.db();
    let now = store::now();
    db.execute(
        "INSERT INTO channels (name, kind, url_sealed, url_hint, min_severity, enabled, created_by, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
        params![name, kind, s.sealer.seal(url), hint(url), min, r.enabled.unwrap_or(true), a.username, now],
    )
    .map_err(unique("channel", name))?;
    let v = load_channel(&db, db.last_insert_rowid())?;
    record(
        &db,
        &a,
        "channel_create",
        format!("channel {name}"),
        Some(format!("{kind} {}", hint(url))),
    );
    Ok((StatusCode::CREATED, Json(v)))
}

async fn update_channel(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<ChannelReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    if r.name.is_some() || r.kind.is_some() {
        return Err(ApiError::unprocessable(
            "name and kind are fixed; create another channel",
        ));
    }
    if let Some(u) = &r.url {
        check_url(u)?;
    }
    if let Some(m) = &r.min_severity
        && !["minor", "major", "critical"].contains(&m.as_str())
    {
        return Err(ApiError::unprocessable(
            "min_severity is minor, major or critical",
        ));
    }
    let db = s.db();
    let cur = load_channel(&db, id)?;
    db.execute(
        "UPDATE channels SET url_sealed = coalesce(?1, url_sealed), url_hint = coalesce(?2, url_hint),
             min_severity = coalesce(?3, min_severity), enabled = coalesce(?4, enabled), updated_at = ?5 WHERE id = ?6",
        params![
            r.url.as_deref().map(|u| s.sealer.seal(u)),
            r.url.as_deref().map(hint),
            r.min_severity,
            r.enabled,
            store::now(),
            id
        ],
    )?;
    let v = load_channel(&db, id)?;
    record(
        &db,
        &a,
        "channel_update",
        format!("channel {}", cur["name"].as_str().unwrap_or("")),
        Some(format!(
            "url {}, min {}, enabled {}",
            if r.url.is_some() {
                "changed"
            } else {
                "unchanged"
            },
            v["min_severity"],
            v["enabled"]
        )),
    );
    Ok(Json(v))
}

async fn delete_channel(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    a.require(Role::Admin)?;
    let db = s.db();
    let cur = load_channel(&db, id)?;
    db.execute("DELETE FROM channels WHERE id = ?1", [id])?;
    record(
        &db,
        &a,
        "channel_delete",
        format!("channel {}", cur["name"].as_str().unwrap_or("")),
        None,
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Queues a test message; the delivery log shows the outcome within seconds.
async fn test_channel(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Admin)?;
    if !s.allow("channel_test", &a.username, 10, 60) {
        return Err(ApiError::rate_limited());
    }
    let db = s.db();
    load_channel(&db, id)?;
    let now = store::now();
    let payload = json!({"event": "test", "severity": "minor", "message": "test", "by": a.username, "at": iso(now)});
    db.execute(
        "INSERT INTO notifications (channel_id, event, payload, status, next_at, created_at) VALUES (?1, 'test', ?2, 'pending', ?3, ?3)",
        params![id, payload.to_string(), now],
    )?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"notification": db.last_insert_rowid()})),
    ))
}

async fn list_notifications(State(s): State<Shared>, a: Auth) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    // A group-limited user sees only notifications about alerts on their servers.
    let scope = a.scope(&db)?;
    let items: Vec<J> = db
        .prepare(&format!(
            "SELECT n.id, c.name, n.alert_id, n.event, n.status, n.attempts, n.last_error, n.created_at, n.sent_at
             FROM notifications n JOIN channels c ON c.id = n.channel_id
             WHERE ?1 IS NULL OR n.alert_id IN (SELECT al.id FROM alerts al WHERE {})
             ORDER BY n.id DESC LIMIT 100",
            super::server_in_scope("al.server_id", 1)
        ))?
        .query_map([scope], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?, "channel": r.get::<_, String>(1)?, "alert_id": r.get::<_, Option<i64>>(2)?,
                "event": r.get::<_, String>(3)?, "status": r.get::<_, String>(4)?, "attempts": r.get::<_, i64>(5)?,
                "error": r.get::<_, Option<String>>(6)?, "created_at": iso(r.get(7)?), "sent_at": store::iso_opt(r.get(8)?),
            }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(json!({ "items": items })))
}

// ------------------------------------------------------------------------------------------------- maintenance

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaintenanceReq {
    name: String,
    server_id: Option<i64>,
    group_id: Option<i64>,
    /// Unix seconds; default now.
    starts_at: Option<i64>,
    /// Minutes from the start, 5 minutes to 7 days.
    duration_minutes: i64,
    /// Default: true for an administrator. Only administrators may block automations (they own them).
    block_automation: Option<bool>,
    #[serde(default)]
    reason: String,
}

/// Windows a group-limited user sees: fleet-wide ones (they cover the user's servers too) and those on their servers
/// or groups. `?n` is the scope.
fn window_in_scope(n: usize) -> String {
    format!(
        "(?{n} IS NULL OR (m.server_id IS NULL AND m.group_id IS NULL) OR m.group_id IN (SELECT value FROM json_each(?{n}))
          OR {})",
        super::server_in_scope("m.server_id", n)
    )
}

async fn list_maintenance(State(s): State<Shared>, a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    let now = store::now();
    let scope = a.scope(&db)?;
    let items: Vec<J> = db
        .prepare(&format!(
            "SELECT m.id, m.name, m.server_id, s.name, m.group_id, g.name, m.starts_at, m.ends_at, m.block_automation,
                    m.reason, m.created_by
             FROM maintenance m LEFT JOIN servers s ON s.id = m.server_id LEFT JOIN groups g ON g.id = m.group_id
             WHERE m.ends_at > ?1 - 7 * 86400 AND {} ORDER BY m.starts_at DESC LIMIT 200",
            window_in_scope(2)
        ))?
        .query_map(params![now, scope], |r| {
            let (start, end): (i64, i64) = (r.get(6)?, r.get(7)?);
            Ok(json!({
                "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                "server": r.get::<_, Option<i64>>(2)?.map(|id| json!({"id": id, "name": r.get::<_, Option<String>>(3).ok().flatten()})),
                "group": r.get::<_, Option<i64>>(4)?.map(|id| json!({"id": id, "name": r.get::<_, Option<String>>(5).ok().flatten()})),
                "starts_at": iso(start), "ends_at": iso(end), "block_automation": r.get::<_, bool>(8)?,
                "reason": r.get::<_, String>(9)?, "created_by": r.get::<_, String>(10)?,
                "state": if now < start { "scheduled" } else if now < end { "active" } else { "ended" },
            }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(json!({ "items": items })))
}

async fn create_maintenance(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<MaintenanceReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Operator)?;
    let name = r.name.trim();
    if name.is_empty() || name.len() > 200 {
        return Err(ApiError::unprocessable(
            "a name of 1–200 characters is required",
        ));
    }
    if r.server_id.is_some() && r.group_id.is_some() {
        return Err(ApiError::unprocessable(
            "a window covers a server, a group, or (neither) everything",
        ));
    }
    if !(5..=10_080).contains(&r.duration_minutes) {
        return Err(ApiError::unprocessable("duration_minutes is 5–10080"));
    }
    let now = store::now();
    let start = r.starts_at.unwrap_or(now);
    if !(now - 60..=now + 90 * 86_400).contains(&start) {
        return Err(ApiError::unprocessable(
            "starts_at is between now and 90 days ahead",
        ));
    }
    // Holding alerts back on every server, or stopping the administrators' automations, is an administrator's call.
    let admin = a.role >= Role::Admin;
    if !admin && r.server_id.is_none() && r.group_id.is_none() {
        return Err(ApiError::forbidden(
            "only an administrator can put every server in maintenance",
        ));
    }
    let block = r.block_automation.unwrap_or(admin);
    if block && !admin {
        return Err(ApiError::forbidden(
            "only an administrator can block automations; leave block_automation off",
        ));
    }
    let db = s.db();
    if let Some(id) = r.server_id {
        a.see_server(&db, id)?;
    }
    if let (Some(g), Some(scope)) = (r.group_id, a.scope(&db)?)
        && !serde_json::from_str::<Vec<i64>>(&scope)
            .unwrap_or_default()
            .contains(&g)
    {
        return Err(ApiError::not_found("group"));
    }
    for (table, id) in [("servers", r.server_id), ("groups", r.group_id)] {
        if let Some(id) = id
            && !db.query_row(
                &format!("SELECT EXISTS (SELECT 1 FROM {table} WHERE id = ?1)"),
                [id],
                |x| x.get::<_, bool>(0),
            )?
        {
            return Err(ApiError::unprocessable(format!(
                "no such {}",
                &table[..table.len() - 1]
            )));
        }
    }
    db.execute(
        "INSERT INTO maintenance (name, server_id, group_id, starts_at, ends_at, block_automation, reason, created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            name, r.server_id, r.group_id, start, start + r.duration_minutes * 60, block,
            r.reason.chars().take(1000).collect::<String>(), a.username, now
        ],
    )?;
    let id = db.last_insert_rowid();
    record(
        &db,
        &a,
        "maintenance_create",
        format!("maintenance {name}"),
        Some(format!(
            "{} from {} for {} min, automation {}",
            match (r.server_id, r.group_id) {
                (Some(s), _) => format!("server #{s}"),
                (_, Some(g)) => format!("group #{g}"),
                _ => "everything".into(),
            },
            iso(start),
            r.duration_minutes,
            if block { "blocked" } else { "allowed" }
        )),
    );
    Ok((StatusCode::CREATED, Json(json!({"id": id}))))
}

/// Ends a window now (or removes one that has not started yet: ending it would leave ends_at <= starts_at); history
/// is kept.
async fn end_maintenance(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    a.require(Role::Operator)?;
    let db = s.db();
    let now = store::now();
    let (name, owner): (String, String) = db
        .query_row(
            "SELECT name, created_by FROM maintenance WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("maintenance window"))?;
    // Ending someone else's window could let their automations run mid-change.
    if a.role < Role::Admin && owner != a.username {
        return Err(ApiError::forbidden(
            "only its creator or an administrator can end this window",
        ));
    }
    db.execute(
        "DELETE FROM maintenance WHERE id = ?1 AND starts_at >= ?2",
        params![id, now],
    )?;
    db.execute(
        "UPDATE maintenance SET ends_at = ?1 WHERE id = ?2 AND ends_at > ?1 AND starts_at < ?1",
        params![now, id],
    )?;
    record(
        &db,
        &a,
        "maintenance_end",
        format!("maintenance {name}"),
        None,
    );
    Ok(StatusCode::NO_CONTENT)
}

/// For the overview: windows active now, within the user's scope.
pub fn active(db: &Connection, scope: Option<&str>) -> rusqlite::Result<Vec<J>> {
    let now = store::now();
    db.prepare(&format!(
        "SELECT m.id, m.name, s.name, g.name, m.ends_at, m.block_automation FROM maintenance m
         LEFT JOIN servers s ON s.id = m.server_id LEFT JOIN groups g ON g.id = m.group_id
         WHERE m.starts_at <= ?1 AND m.ends_at > ?1 AND {} ORDER BY m.ends_at",
        window_in_scope(2)
    ))?
    .query_map(params![now, scope], |r| {
        let server: Option<String> = r.get(2)?;
        let group: Option<String> = r.get(3)?;
        Ok(json!({
            "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
            "covers": server.map(|s| format!("server {s}")).or(group.map(|g| format!("group {g}"))).unwrap_or("everything".into()),
            "ends_at": iso(r.get(4)?), "block_automation": r.get::<_, bool>(5)?,
        }))
    })?
    .collect()
}
