//! HTTP and TCP checks run by the control plane (FR-21): definitions, current status and history.

use super::{ApiError, ApiResult, Auth, Body, Q, Role, Shared, confirmed};
use crate::store::{self, Audit, audit, iso, iso_opt};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/checks", get(list).post(create))
        .route("/checks/{id}", get(get_one).patch(update).delete(remove))
        .route("/checks/{id}/results", get(results))
        .route("/checks/{id}/run", post(run_now))
}

pub const MAX_CHECKS: i64 = 1000;

const COLS: &str = "c.id, c.name, c.kind, c.target, c.expect_status, c.body_contains, c.interval_secs, c.timeout_secs,
    c.enabled, c.server_id, s.name, c.status, c.status_since, c.last_checked, c.last_latency_ms, c.last_error,
    c.consecutive_failures, c.created_at, c.cert_warn_days, c.cert_expires_at";

fn row_json(r: &rusqlite::Row) -> rusqlite::Result<J> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?,
        "target": r.get::<_, String>(3)?, "expect_status": r.get::<_, Option<i64>>(4)?,
        "body_contains": r.get::<_, Option<String>>(5)?, "interval_secs": r.get::<_, i64>(6)?,
        "timeout_secs": r.get::<_, i64>(7)?, "enabled": r.get::<_, bool>(8)?,
        "server": r.get::<_, Option<i64>>(9)?.map(|id| json!({ "id": id, "name": r.get::<_, Option<String>>(10).ok().flatten() })),
        "status": r.get::<_, String>(11)?, "status_since": iso_opt(r.get(12)?), "last_checked": iso_opt(r.get(13)?),
        "last_latency_ms": r.get::<_, Option<i64>>(14)?, "last_error": r.get::<_, Option<String>>(15)?,
        "consecutive_failures": r.get::<_, i64>(16)?, "created_at": iso(r.get(17)?),
        "cert_warn_days": r.get::<_, Option<i64>>(18)?, "cert_expires_at": iso_opt(r.get(19)?),
    }))
}

fn load(db: &rusqlite::Connection, id: i64) -> ApiResult<J> {
    db.query_row(
        &format!(
            "SELECT {COLS} FROM checks c LEFT JOIN servers s ON s.id = c.server_id WHERE c.id = ?1"
        ),
        [id],
        row_json,
    )
    .optional()?
    .ok_or_else(|| ApiError::not_found("check"))
}

async fn list(State(s): State<Shared>, _a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    let mut st = db.prepare(&format!(
        "SELECT {COLS} FROM checks c LEFT JOIN servers s ON s.id = c.server_id ORDER BY c.name"
    ))?;
    let items = st
        .query_map([], row_json)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "items": items })))
}

async fn get_one(State(s): State<Shared>, _a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    Ok(Json(load(&s.db(), id)?))
}

#[derive(Deserialize, Default)]
struct CheckReq {
    name: Option<String>,
    kind: Option<String>,
    target: Option<String>,
    expect_status: Option<i64>,
    body_contains: Option<String>,
    interval_secs: Option<i64>,
    timeout_secs: Option<i64>,
    /// HTTPS checks: down when the certificate expires within this many days (1–365); 0 turns it off.
    cert_warn_days: Option<i64>,
    enabled: Option<bool>,
    server_id: Option<i64>,
    confirm: Option<String>,
}

/// Validates a complete definition (after merging an update).
fn validate(
    kind: &str,
    target: &str,
    expect: Option<i64>,
    body: Option<&str>,
    interval: i64,
    timeout: i64,
    cert_warn_days: Option<i64>,
) -> ApiResult<()> {
    if let Some(w) = cert_warn_days {
        if !(1..=365).contains(&w) {
            return Err(ApiError::bad_request(
                "cert_warn_days must be 1–365, or 0 to turn it off",
            ));
        }
        if kind != "http" || !target.starts_with("https://") {
            return Err(ApiError::bad_request(
                "cert_warn_days needs an https:// target",
            ));
        }
    }
    match kind {
        "http" => {
            opspilot_core::actions::validate("check.http", &json!({ "url": target }))
                .map_err(|e| ApiError::bad_request(format!("target: {e}")))?;
        }
        "tcp" => {
            let ok = crate::engine::target_host_port("tcp", target).is_some()
                && opspilot_core::actions::validate("check.tcp", &json!({ "host": target.rsplit_once(':').map_or("", |x| x.0).trim_matches(['[', ']']), "port": 1 })).is_ok();
            if !ok {
                return Err(ApiError::bad_request(
                    "target: a TCP check target is host:port",
                ));
            }
        }
        _ => return Err(ApiError::bad_request("kind is http or tcp")),
    }
    if expect.is_some_and(|e| !(100..=599).contains(&e)) {
        return Err(ApiError::bad_request("expect_status must be 100–599"));
    }
    if body.is_some_and(|b| b.is_empty() || b.chars().count() > 200) {
        return Err(ApiError::bad_request("body_contains has 1–200 characters"));
    }
    if !(10..=86_400).contains(&interval) {
        return Err(ApiError::bad_request("interval_secs must be 10–86400"));
    }
    if !(1..=60).contains(&timeout) || timeout >= interval {
        return Err(ApiError::bad_request(
            "timeout_secs must be 1–60 and shorter than the interval",
        ));
    }
    Ok(())
}

async fn create(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<CheckReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Operator)?;
    let name = r.name.clone().unwrap_or_default();
    super::inventory::validate_name("check", &name)?;
    let kind = r.kind.clone().unwrap_or_default();
    let target = r.target.clone().unwrap_or_default();
    let interval = r.interval_secs.unwrap_or(60);
    // The default timeout stays under a short interval, so `--interval 10` alone is accepted.
    let timeout = r.timeout_secs.unwrap_or((interval - 1).clamp(1, 10));
    validate(
        &kind,
        &target,
        r.expect_status,
        r.body_contains.as_deref(),
        interval,
        timeout,
        r.cert_warn_days.filter(|w| *w != 0),
    )?;
    let db = s.db();
    // Each check holds a worker while it runs; a bound keeps them from crowding out everything else.
    let n: i64 = db.query_row("SELECT count(*) FROM checks", [], |r| r.get(0))?;
    if n >= MAX_CHECKS {
        return Err(ApiError::conflict(format!(
            "at most {MAX_CHECKS} checks; delete unused ones first"
        )));
    }
    let res = db.execute(
        "INSERT INTO checks (name, kind, target, expect_status, body_contains, interval_secs, timeout_secs, enabled, server_id, created_at, cert_warn_days)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![name, kind, target, r.expect_status, r.body_contains, interval, timeout, r.enabled.unwrap_or(true), r.server_id, store::now(), r.cert_warn_days.filter(|w| *w != 0)],
    );
    match res {
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            return Err(ApiError::conflict(format!(
                "a check named {name:?} exists, or the server does not exist"
            )));
        }
        other => other?,
    };
    let id = db.last_insert_rowid();
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "check_create",
            target: Some(format!("check {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!("{kind} {target}")),
        },
    );
    Ok((StatusCode::CREATED, Json(load(&db, id)?)))
}

/// A check that an automation's alert rule watches decides when that automation runs: retargeting, disabling or
/// deleting it (which deletes the rule and the automation) needs the role the automation needs to change.
fn guard_automated(db: &rusqlite::Connection, a: &Auth, check: i64) -> ApiResult<()> {
    let n: i64 = db.query_row(
        "SELECT count(*) FROM automations au JOIN alert_rules r ON r.id = au.alert_rule_id WHERE r.check_id = ?1",
        [check],
        |r| r.get(0),
    )?;
    if n > 0 && a.role < Role::Admin {
        return Err(ApiError::forbidden(
            "an automation runs when this check fails; changing or deleting it needs the admin role",
        ));
    }
    Ok(())
}

async fn update(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<CheckReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    let cur = load(&db, id)?;
    guard_automated(&db, &a, id)?;
    let kind = r
        .kind
        .clone()
        .unwrap_or_else(|| cur["kind"].as_str().unwrap_or("").into());
    let target = r
        .target
        .clone()
        .unwrap_or_else(|| cur["target"].as_str().unwrap_or("").into());
    let expect = r.expect_status.or(cur["expect_status"].as_i64());
    let body = r
        .body_contains
        .clone()
        .or(cur["body_contains"].as_str().map(String::from));
    let interval = r
        .interval_secs
        .unwrap_or(cur["interval_secs"].as_i64().unwrap_or(60));
    let timeout = r
        .timeout_secs
        .unwrap_or(cur["timeout_secs"].as_i64().unwrap_or(10));
    let warn = match r.cert_warn_days {
        Some(0) => None,
        Some(w) => Some(w),
        None => cur["cert_warn_days"].as_i64(),
    };
    validate(
        &kind,
        &target,
        expect,
        body.as_deref(),
        interval,
        timeout,
        warn,
    )?;
    if let Some(n) = &r.name {
        super::inventory::validate_name("check", n)?;
    }
    db.execute(
        "UPDATE checks SET name = coalesce(?1, name), kind = ?2, target = ?3, expect_status = ?4, body_contains = ?5,
             interval_secs = ?6, timeout_secs = ?7, enabled = coalesce(?8, enabled), server_id = coalesce(?9, server_id),
             cert_warn_days = ?11, cert_expires_at = CASE WHEN ?11 IS NULL THEN NULL ELSE cert_expires_at END WHERE id = ?10",
        params![r.name, kind, target, expect, body, interval, timeout, r.enabled, r.server_id, id, warn],
    )?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "check_update",
            target: Some(format!("check #{id}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    Ok(Json(load(&db, id)?))
}

async fn remove(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<CheckReq>,
) -> ApiResult<StatusCode> {
    a.require(Role::Operator)?;
    let db = s.db();
    let name = load(&db, id)?["name"].as_str().unwrap_or("").to_string();
    guard_automated(&db, &a, id)?;
    confirmed(&r.confirm, &name)?;
    db.execute("DELETE FROM checks WHERE id = ?1", [id])?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "check_delete",
            target: Some(format!("check {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

async fn run_now(State(s): State<Shared>, a: Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    a.require(Role::Operator)?;
    let n = s
        .db()
        .execute("UPDATE checks SET last_checked = NULL WHERE id = ?1", [id])?;
    if n == 0 {
        return Err(ApiError::not_found("check"));
    }
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
struct RangeQ {
    range: Option<String>,
}

async fn results(
    State(s): State<Shared>,
    _a: Auth,
    Path(id): Path<i64>,
    Q(q): Q<RangeQ>,
) -> ApiResult<Json<J>> {
    let range = q.range.unwrap_or_else(|| "24h".into());
    let (back, bucket, _) = super::inventory::range_plan(&range)
        .ok_or_else(|| ApiError::bad_request("range is one of 1h, 6h, 24h, 7d, 30d"))?;
    let db = s.db();
    load(&db, id)?;
    let now = store::now();
    let mut st = db.prepare(
        "SELECT at / ?3 * ?3 AS b, count(*), sum(ok), avg(latency_ms), max(latency_ms) FROM check_results
         WHERE check_id = ?1 AND at >= ?2 GROUP BY b ORDER BY b",
    )?;
    let points = st
        .query_map(params![id, now - back, bucket.max(60)], |r| {
            Ok(json!({ "t": r.get::<_, i64>(0)?, "total": r.get::<_, i64>(1)?, "ok": r.get::<_, i64>(2)?,
                       "latency_avg": r.get::<_, Option<f64>>(3)?, "latency_max": r.get::<_, Option<i64>>(4)? }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let (total, ok): (i64, i64) = db.query_row(
        "SELECT count(*), coalesce(sum(ok), 0) FROM check_results WHERE check_id = ?1 AND at >= ?2",
        params![id, now - back],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let mut st = db.prepare("SELECT at, error FROM check_results WHERE check_id = ?1 AND ok = 0 ORDER BY at DESC LIMIT 20")?;
    let failures = st
        .query_map([id], |r| {
            Ok(json!({ "at": iso(r.get(0)?), "error": r.get::<_, Option<String>>(1)? }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({
        "range": range, "points": points, "recent_failures": failures,
        "availability_pct": if total > 0 { Some(100.0 * ok as f64 / total as f64) } else { None },
    })))
}
