//! Procedures, runs, approvals and automations (FR-34, FR-40…42). Admins write procedures and automations;
//! starting a run needs the role of its highest step class; approving needs the required role and a different
//! person from the requester.

use super::executions::{self, Authorized, Enqueued, NewExecution};
use super::inventory::validate_name;
use super::{ApiError, ApiResult, Auth, Body, Page, Q, Role, Shared, confirmed, paged};
use crate::runs::{self, Start, Started, Starter, Step};
use crate::store::{self, Audit, audit, iso, iso_opt};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use opspilot_core::actions::Class;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/procedures", get(list_procedures).post(create_procedure))
        .route(
            "/procedures/{id}",
            get(get_procedure)
                .put(update_procedure)
                .delete(delete_procedure),
        )
        .route("/procedures/{id}/runs", post(start_run))
        .route("/runs", get(list_runs))
        .route("/runs/{id}", get(get_run))
        .route("/runs/{id}/cancel", post(cancel_run))
        .route("/approvals", get(list_approvals))
        .route("/approvals/{id}/approve", post(approve))
        .route("/approvals/{id}/reject", post(reject))
        .route(
            "/automations",
            get(list_automations).post(create_automation),
        )
        .route(
            "/automations/{id}",
            get(get_automation)
                .put(update_automation)
                .delete(delete_automation),
        )
}

// ------------------------------------------------------------------------------------------------------ procedures

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcedureReq {
    name: Option<String>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    requires_approval: bool,
    steps: Vec<Step>,
}

fn procedure_json(db: &Connection, id: i64, version: Option<i64>) -> ApiResult<J> {
    let (name, description, current, approval, by, created, updated): (String, String, i64, bool, String, i64, i64) = db
        .query_row(
            "SELECT name, description, version, requires_approval, created_by, created_at, updated_at FROM procedures WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("procedure"))?;
    let v = version.unwrap_or(current);
    let steps: String = db
        .query_row(
            "SELECT steps FROM procedure_versions WHERE procedure_id = ?1 AND version = ?2",
            params![id, v],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("procedure version"))?;
    let versions: Vec<J> = db
        .prepare("SELECT version, created_by, created_at FROM procedure_versions WHERE procedure_id = ?1 ORDER BY version DESC")?
        .query_map([id], |r| {
            Ok(json!({"version": r.get::<_, i64>(0)?, "created_by": r.get::<_, String>(1)?, "created_at": iso(r.get(2)?)}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let automations: Vec<J> = db
        .prepare("SELECT id, name, version, enabled FROM automations WHERE procedure_id = ?1 ORDER BY name")?
        .query_map([id], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "version": r.get::<_, i64>(2)?, "enabled": r.get::<_, bool>(3)?}))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(json!({
        "id": id, "name": name, "description": description, "version": current, "shown_version": v,
        "requires_approval": approval, "created_by": by, "created_at": iso(created), "updated_at": iso(updated),
        "steps": serde_json::from_str::<J>(&steps).unwrap_or(J::Null), "versions": versions, "automations": automations,
    }))
}

async fn list_procedures(State(s): State<Shared>, _a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    let items: Vec<J> = db
        .prepare(
            "SELECT p.id, p.name, p.description, p.version, p.requires_approval, p.updated_at, v.steps,
                    (SELECT max(created_at) FROM runs WHERE procedure_id = p.id)
             FROM procedures p JOIN procedure_versions v ON v.procedure_id = p.id AND v.version = p.version ORDER BY p.name",
        )?
        .query_map([], |r| {
            let steps: Vec<J> = serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default();
            Ok(json!({
                "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "description": r.get::<_, String>(2)?,
                "version": r.get::<_, i64>(3)?, "requires_approval": r.get::<_, bool>(4)?, "updated_at": iso(r.get(5)?),
                "steps": steps.len(), "last_run_at": iso_opt(r.get(7)?),
            }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(json!({ "items": items })))
}

async fn create_procedure(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<ProcedureReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Admin)?;
    let name = r.name.clone().unwrap_or_default();
    validate_name("procedure", &name)?;
    let mut db = s.db();
    runs::validate_steps(&db, &r.steps)?;
    let now = store::now();
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO procedures (name, description, version, requires_approval, created_by, created_at, updated_at)
         VALUES (?1, ?2, 1, ?3, ?4, ?5, ?5)",
        params![name, r.description.chars().take(1000).collect::<String>(), r.requires_approval, a.username, now],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
            ApiError::conflict(format!("a procedure named {name} exists"))
        }
        e => e.into(),
    })?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO procedure_versions (procedure_id, version, steps, created_by, created_at) VALUES (?1, 1, ?2, ?3, ?4)",
        params![id, serde_json::to_string(&r.steps).unwrap_or_default(), a.username, now],
    )?;
    tx.commit()?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "procedure_create",
            target: Some(format!("procedure {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!("{} steps", r.steps.len())),
        },
    );
    Ok((StatusCode::CREATED, Json(procedure_json(&db, id, None)?)))
}

#[derive(Deserialize, Default)]
struct VersionQ {
    version: Option<i64>,
}

async fn get_procedure(
    State(s): State<Shared>,
    _a: Auth,
    Path(id): Path<i64>,
    Q(q): Q<VersionQ>,
) -> ApiResult<Json<J>> {
    Ok(Json(procedure_json(&s.db(), id, q.version)?))
}

/// Saves a new version. Runs keep the version they started with; automations stay pinned to theirs.
async fn update_procedure(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<ProcedureReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    let mut db = s.db();
    runs::validate_steps(&db, &r.steps)?;
    let now = store::now();
    let tx = db.transaction()?;
    let (name, version): (String, i64) = tx
        .query_row(
            "SELECT name, version FROM procedures WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("procedure"))?;
    if r.name.as_ref().is_some_and(|n| n != &name) {
        return Err(ApiError::unprocessable(
            "a procedure cannot be renamed; create a new one",
        ));
    }
    tx.execute(
        "UPDATE procedures SET description = ?1, requires_approval = ?2, version = ?3, updated_at = ?4 WHERE id = ?5",
        params![r.description.chars().take(1000).collect::<String>(), r.requires_approval, version + 1, now, id],
    )?;
    tx.execute(
        "INSERT INTO procedure_versions (procedure_id, version, steps, created_by, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, version + 1, serde_json::to_string(&r.steps).unwrap_or_default(), a.username, now],
    )?;
    tx.commit()?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "procedure_update",
            target: Some(format!("procedure {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!(
                "version {}, {} steps, approval {}",
                version + 1,
                r.steps.len(),
                r.requires_approval
            )),
        },
    );
    Ok(Json(procedure_json(&db, id, None)?))
}

#[derive(Deserialize)]
struct ConfirmReq {
    confirm: Option<String>,
}

async fn delete_procedure(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<ConfirmReq>,
) -> ApiResult<StatusCode> {
    a.require(Role::Admin)?;
    let db = s.db();
    let name: String = db
        .query_row("SELECT name FROM procedures WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| ApiError::not_found("procedure"))?;
    confirmed(&r.confirm, &name)?;
    let active: i64 = db.query_row(
        "SELECT count(*) FROM runs WHERE procedure_id = ?1 AND status IN ('running', 'pending_approval')",
        [id],
        |r| r.get(0),
    )?;
    if active > 0 {
        return Err(ApiError::conflict(
            "the procedure has active runs; cancel them first",
        ));
    }
    db.execute("DELETE FROM procedures WHERE id = ?1", [id])?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "procedure_delete",
            target: Some(format!("procedure {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some("its automations were deleted; its runs are kept".into()),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------------------------------------------------ runs

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunReq {
    #[serde(default)]
    dry_run: bool,
    reason: Option<String>,
    /// For procedures with disruptive steps: the procedure's name, typed.
    confirm: Option<String>,
    incident_id: Option<i64>,
}

async fn start_run(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<RunReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(if r.dry_run {
        Role::Viewer
    } else {
        Role::Operator
    })?;
    {
        // Every step's server must be within a scoped user's groups.
        let db = s.db();
        if a.scope(&db)?.is_some() {
            let raw: String = db
                .query_row(
                    "SELECT v.steps FROM procedures p JOIN procedure_versions v ON v.procedure_id = p.id AND v.version = p.version
                     WHERE p.id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or_else(|| ApiError::not_found("procedure"))?;
            for step in serde_json::from_str::<Vec<Step>>(&raw).unwrap_or_default() {
                if step.wait_for_check.is_none() {
                    let sid = runs::server_id(&db, &step.server)?.unwrap_or(-1);
                    a.see_server(&db, sid).map_err(|_| {
                        ApiError::forbidden(format!(
                            "step {}: its server is outside your server groups",
                            step.name
                        ))
                    })?;
                }
            }
        }
    }
    if !r.dry_run && !s.allow("execute", &a.username, 60, 60) {
        return Err(ApiError::rate_limited());
    }
    let s2 = s.clone();
    let out = super::blocking(move || {
        runs::start(
            &s2,
            Start {
                procedure_id: id,
                version: None,
                requested_by: &a.username,
                starter: Starter::User {
                    role: a.role,
                    confirm: r.confirm.as_deref(),
                },
                trigger: "manual".into(),
                reason: r.reason.as_deref(),
                incident_id: r.incident_id,
                dry_run: r.dry_run,
            },
        )
    })
    .await?;
    let db = s.db();
    Ok(match out {
        Started::DryRun(plan) => (StatusCode::OK, Json(plan)),
        Started::Running(run) => (StatusCode::CREATED, Json(run_json(&db, run)?)),
        Started::Held { run, approval } => (
            StatusCode::ACCEPTED,
            Json(json!({ "run": run_json(&db, run)?, "approval": load_approval(&db, approval)? })),
        ),
    })
}

const RUN_COLS: &str = "id, procedure_id, procedure_name, version, status, requested_by, trigger, reason, decision, incident_id,
    automation_id, step, created_at, started_at, finished_at, cancelled_by, steps";

fn run_row(r: &rusqlite::Row) -> rusqlite::Result<J> {
    let steps: Vec<J> = serde_json::from_str(&r.get::<_, String>(16)?).unwrap_or_default();
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "procedure": {"id": r.get::<_, Option<i64>>(1)?, "name": r.get::<_, String>(2)?, "version": r.get::<_, i64>(3)?},
        "status": r.get::<_, String>(4)?, "requested_by": r.get::<_, String>(5)?, "trigger": r.get::<_, String>(6)?,
        "reason": r.get::<_, Option<String>>(7)?, "decision": r.get::<_, String>(8)?,
        "incident_id": r.get::<_, Option<i64>>(9)?, "automation_id": r.get::<_, Option<i64>>(10)?,
        "current_step": r.get::<_, i64>(11)? + 1, "step_count": steps.len(),
        "created_at": iso(r.get(12)?), "started_at": iso_opt(r.get(13)?), "finished_at": iso_opt(r.get(14)?),
        "cancelled_by": r.get::<_, Option<String>>(15)?, "steps": steps,
    }))
}

pub fn run_json(db: &Connection, id: i64) -> ApiResult<J> {
    let mut v = db
        .query_row(
            &format!("SELECT {RUN_COLS} FROM runs WHERE id = ?1"),
            [id],
            run_row,
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("run"))?;
    v["events"] = db
        .prepare("SELECT at, step, kind, message, execution_id FROM run_events WHERE run_id = ?1 ORDER BY id")?
        .query_map([id], |r| {
            Ok(json!({"at": iso(r.get(0)?), "step": r.get::<_, Option<i64>>(1)?, "kind": r.get::<_, String>(2)?,
                "message": r.get::<_, String>(3)?, "execution_id": r.get::<_, Option<i64>>(4)?}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into();
    v["executions"] = db
        .prepare("SELECT id, server_name, summary, status, class FROM executions WHERE run_id = ?1 ORDER BY id")?
        .query_map([id], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "server": r.get::<_, String>(1)?, "summary": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?, "class": r.get::<_, String>(4)?}))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into();
    Ok(v)
}

#[derive(Deserialize, Default)]
struct RunFilter {
    procedure_id: Option<i64>,
    status: Option<String>,
    limit: Option<u32>,
    cursor: Option<i64>,
}

/// A user limited to server groups sees only the runs and approval requests they made (3.0).
fn own_only(db: &Connection, a: &Auth) -> ApiResult<Option<String>> {
    Ok(a.scope(db)?.map(|_| a.username.clone()))
}

fn run_visible(db: &Connection, a: &Auth, id: i64) -> ApiResult<()> {
    if let Some(me) = own_only(db, a)? {
        let by: Option<String> = db
            .query_row("SELECT requested_by FROM runs WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        if by.as_deref() != Some(me.as_str()) {
            return Err(ApiError::not_found("run"));
        }
    }
    Ok(())
}

async fn list_runs(State(s): State<Shared>, a: Auth, Q(f): Q<RunFilter>) -> ApiResult<Json<J>> {
    let page = Page {
        limit: f.limit,
        cursor: f.cursor,
    };
    let limit = page.limit();
    let db = s.db();
    let items = db
        .prepare(&format!(
            "SELECT {RUN_COLS} FROM runs WHERE id < ?1 AND (?2 IS NULL OR procedure_id = ?2) AND (?3 IS NULL OR status = ?3)
               AND (?5 IS NULL OR requested_by = ?5)
             ORDER BY id DESC LIMIT ?4"
        ))?
        .query_map(params![page.before(), f.procedure_id, f.status, limit + 1, own_only(&db, &a)?], |r| {
            let mut v = run_row(r)?;
            v.as_object_mut().map(|o| o.remove("steps"));
            Ok((r.get::<_, i64>(0)?, v))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(paged(items, limit))
}

async fn get_run(State(s): State<Shared>, a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    let db = s.db();
    run_visible(&db, &a, id)?;
    Ok(Json(run_json(&db, id)?))
}

async fn cancel_run(State(s): State<Shared>, a: Auth, Path(id): Path<i64>) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    run_visible(&db, &a, id)?;
    if !runs::cancel(&db, id, &a.username)? {
        let v = run_json(&db, id)?;
        return Err(ApiError::conflict(format!(
            "the run is already {}",
            v["status"].as_str().unwrap_or("")
        )));
    }
    let v = run_json(&db, id)?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "run_cancel",
            target: Some(format!(
                "procedure {}",
                v["procedure"]["name"].as_str().unwrap_or("")
            )),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!("run #{id}")),
        },
    );
    Ok(Json(v))
}

// ------------------------------------------------------------------------------------------------------- approvals

const APPROVAL_COLS: &str =
    "id, kind, run_id, request, class, summary, requested_by, required_role, status, created_at,
    expires_at, decided_by, decided_at, note, execution_id";

fn approval_row(r: &rusqlite::Row) -> rusqlite::Result<J> {
    let request: Option<J> = r
        .get::<_, Option<String>>(3)?
        .and_then(|t| serde_json::from_str(&t).ok());
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "run_id": r.get::<_, Option<i64>>(2)?,
        "request": request, "class": r.get::<_, String>(4)?, "summary": r.get::<_, String>(5)?,
        "requested_by": r.get::<_, String>(6)?, "required_role": r.get::<_, String>(7)?, "status": r.get::<_, String>(8)?,
        "created_at": iso(r.get(9)?), "expires_at": iso(r.get(10)?), "decided_by": r.get::<_, Option<String>>(11)?,
        "decided_at": iso_opt(r.get(12)?), "note": r.get::<_, Option<String>>(13)?,
        "execution_id": r.get::<_, Option<i64>>(14)?,
    }))
}

pub fn load_approval(db: &Connection, id: i64) -> ApiResult<J> {
    db.query_row(
        &format!("SELECT {APPROVAL_COLS} FROM approvals WHERE id = ?1"),
        [id],
        approval_row,
    )
    .optional()?
    .ok_or_else(|| ApiError::not_found("approval"))
}

#[derive(Deserialize, Default)]
struct ApprovalFilter {
    status: Option<String>,
    limit: Option<u32>,
    cursor: Option<i64>,
}

async fn list_approvals(
    State(s): State<Shared>,
    a: Auth,
    Q(f): Q<ApprovalFilter>,
) -> ApiResult<Json<J>> {
    let page = Page {
        limit: f.limit,
        cursor: f.cursor,
    };
    let limit = page.limit();
    let db = s.db();
    let items = db
        .prepare(&format!(
            "SELECT {APPROVAL_COLS} FROM approvals WHERE id < ?1 AND (?2 IS NULL OR status = ?2)
               AND (?4 IS NULL OR requested_by = ?4) ORDER BY id DESC LIMIT ?3"
        ))?
        .query_map(
            params![page.before(), f.status, limit + 1, own_only(&db, &a)?],
            |r| Ok((r.get::<_, i64>(0)?, approval_row(r)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(paged(items, limit))
}

#[derive(Deserialize, Default)]
struct DecideReq {
    note: Option<String>,
}

/// The pending approval, if this user may decide it.
fn decidable(db: &Connection, id: i64, a: &Auth, approving: bool) -> ApiResult<J> {
    let ap = load_approval(db, id)?;
    if ap["status"] != "pending" || ap["expires_at"].as_str() <= Some(iso(store::now()).as_str()) {
        return Err(ApiError::conflict(format!(
            "the approval request is {}",
            ap["status"].as_str().unwrap_or("")
        )));
    }
    let required =
        Role::parse(ap["required_role"].as_str().unwrap_or("admin")).unwrap_or(Role::Admin);
    let own = ap["requested_by"] == a.username.as_str();
    if !own && a.scope(db)?.is_some() {
        return Err(ApiError::forbidden(
            "users limited to server groups can only withdraw their own requests",
        ));
    }
    if approving && own {
        return Err(ApiError::forbidden(
            "you requested this; another person must approve it",
        ));
    }
    if !own && a.role < required {
        return Err(ApiError::forbidden(format!(
            "deciding this request needs the {} role (yours: {})",
            required.as_str(),
            a.role.as_str()
        )));
    }
    Ok(ap)
}

async fn approve(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<DecideReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let note = r.note.map(|n| n.chars().take(500).collect::<String>());
    let ap = {
        let db = s.db();
        let ap = decidable(&db, id, &a, true)?;
        // Claimed first, so two approvers cannot both queue the request.
        let claimed = db.execute(
            "UPDATE approvals SET status = 'approved', decided_by = ?1, decided_at = ?2, note = ?3 WHERE id = ?4 AND status = 'pending'",
            params![a.username, store::now(), note, id],
        )?;
        if claimed == 0 {
            return Err(ApiError::conflict(
                "the approval request was decided meanwhile",
            ));
        }
        ap
    };
    if ap["kind"] == "execution" {
        let req = ap["request"].clone();
        let requester = ap["requested_by"].as_str().unwrap_or("").to_string();
        let classes: Vec<Class> = ap["class"]
            .as_str()
            .and_then(Class::parse)
            .into_iter()
            .collect();
        let approver = format!("{} ({})", a.username, a.role.as_str());
        let s2 = s.clone();
        let out = super::blocking(move || {
            executions::enqueue(
                &s2,
                NewExecution {
                    server_id: req["server_id"].as_i64().unwrap_or(0),
                    action: req["action"].as_str().unwrap_or(""),
                    params: &req["params"],
                    requested_by: &requester,
                    auth: Authorized::Earlier {
                        why: format!(
                            "requested by {requester}: {}; approved by {approver}",
                            req["decision"].as_str().unwrap_or("")
                        ),
                        classes,
                        server_name: req["server_name"].as_str().map(str::to_string),
                    },
                    reason: req["reason"].as_str(),
                    run_id: None,
                    incident_id: req["incident_id"].as_i64(),
                },
            )
        })
        .await;
        let db = s.db();
        match out {
            Ok(Enqueued::Queued(eid)) => {
                db.execute(
                    "UPDATE approvals SET execution_id = ?1 WHERE id = ?2",
                    params![eid, id],
                )?;
            }
            Ok(Enqueued::Held(_)) => unreachable!("approved requests are never held again"),
            Err(e) => {
                // Nothing was queued: the request stays pending, to be approved later or rejected.
                db.execute(
                    "UPDATE approvals SET status = 'pending', decided_by = NULL, decided_at = NULL, note = NULL WHERE id = ?1",
                    [id],
                )?;
                return Err(e);
            }
        }
    }
    let db = s.db();
    if let Some(run) = ap["run_id"].as_i64()
        && db.execute(
            "UPDATE runs SET status = 'running', started_at = ?1 WHERE id = ?2 AND status = 'pending_approval'",
            params![store::now(), run],
        )? == 1
    {
        runs::event(&db, run, None, "approved", &format!("approved by {} ({})", a.username, a.role.as_str()), None);
    }
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "approval_approve",
            target: Some(ap["summary"].as_str().unwrap_or("").to_string()),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!(
                "approval #{id}, requested by {}",
                ap["requested_by"].as_str().unwrap_or("")
            )),
        },
    );
    Ok(Json(load_approval(&db, id)?))
}

async fn reject(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<DecideReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Operator)?;
    let db = s.db();
    let ap = decidable(&db, id, &a, false)?;
    let now = store::now();
    db.execute(
        "UPDATE approvals SET status = 'rejected', decided_by = ?1, decided_at = ?2, note = ?3 WHERE id = ?4 AND status = 'pending'",
        params![a.username, now, r.note.map(|n| n.chars().take(500).collect::<String>()), id],
    )?;
    if let Some(run) = ap["run_id"].as_i64()
        && db.execute(
            "UPDATE runs SET status = 'rejected', finished_at = ?1 WHERE id = ?2 AND status = 'pending_approval'",
            params![now, run],
        )? == 1
    {
        runs::event(&db, run, None, "rejected", &format!("rejected by {}; nothing ran", a.username), None);
    }
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "approval_reject",
            target: Some(ap["summary"].as_str().unwrap_or("").to_string()),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!("approval #{id}")),
        },
    );
    Ok(Json(load_approval(&db, id)?))
}

// ----------------------------------------------------------------------------------------------------- automations

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutomationReq {
    name: Option<String>,
    procedure_id: Option<i64>,
    /// Pinned procedure version; default: the current one.
    version: Option<i64>,
    trigger: Option<String>,
    interval_minutes: Option<i64>,
    alert_rule_id: Option<i64>,
    allowed_classes: Option<Vec<String>>,
    max_runs_per_hour: Option<i64>,
    /// A schedule at this UTC time every day ("HH:MM"), instead of interval_minutes (3.0).
    daily_at: Option<String>,
    /// After a failed run, no new run for this long (0–1440 minutes; 3.0).
    cooldown_minutes: Option<i64>,
    enabled: Option<bool>,
    /// Enabling needs the automation's name, typed: from then on it runs without anyone clicking.
    confirm: Option<String>,
}

const AUTO_COLS: &str = "a.id, a.name, a.procedure_id, p.name, a.version, p.version, a.trigger, a.interval_minutes,
    a.alert_rule_id, a.allowed_classes, a.max_runs_per_hour, a.enabled, a.next_run_at, a.last_run_at, a.last_result,
    a.created_by, a.created_at, a.updated_at, a.daily_at, a.cooldown_minutes, a.cooldown_until";

fn automation_row(r: &rusqlite::Row) -> rusqlite::Result<J> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
        "procedure": {"id": r.get::<_, i64>(2)?, "name": r.get::<_, String>(3)?, "current_version": r.get::<_, i64>(5)?},
        "version": r.get::<_, i64>(4)?, "trigger": r.get::<_, String>(6)?,
        "interval_minutes": r.get::<_, Option<i64>>(7)?, "alert_rule_id": r.get::<_, Option<i64>>(8)?,
        "allowed_classes": serde_json::from_str::<J>(&r.get::<_, String>(9)?).unwrap_or(J::Null),
        "max_runs_per_hour": r.get::<_, i64>(10)?, "enabled": r.get::<_, bool>(11)?,
        "next_run_at": iso_opt(r.get(12)?), "last_run_at": iso_opt(r.get(13)?),
        "last_result": r.get::<_, Option<String>>(14)?, "created_by": r.get::<_, String>(15)?,
        "created_at": iso(r.get(16)?), "updated_at": iso(r.get(17)?),
        "daily_at": r.get::<_, Option<String>>(18)?, "cooldown_minutes": r.get::<_, i64>(19)?,
        // Only while it lasts.
        "cooldown_until": iso_opt(r.get::<_, Option<i64>>(20)?.filter(|t| *t > store::now())),
    }))
}

fn load_automation(db: &Connection, id: i64) -> ApiResult<J> {
    db.query_row(
        &format!("SELECT {AUTO_COLS} FROM automations a JOIN procedures p ON p.id = a.procedure_id WHERE a.id = ?1"),
        [id],
        automation_row,
    )
    .optional()?
    .ok_or_else(|| ApiError::not_found("automation"))
}

async fn list_automations(State(s): State<Shared>, _a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    let items: Vec<J> = db
        .prepare(&format!(
            "SELECT {AUTO_COLS} FROM automations a JOIN procedures p ON p.id = a.procedure_id ORDER BY a.name"
        ))?
        .query_map([], automation_row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(json!({ "items": items })))
}

async fn get_automation(
    State(s): State<Shared>,
    _a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Json<J>> {
    Ok(Json(load_automation(&s.db(), id)?))
}

fn classes(list: &[String]) -> ApiResult<String> {
    if list.is_empty() {
        return Err(ApiError::unprocessable(
            "allowed_classes names at least one class",
        ));
    }
    for c in list {
        Class::parse(c).ok_or_else(|| ApiError::unprocessable(format!("unknown class {c:?}")))?;
    }
    Ok(serde_json::to_string(list).unwrap_or_default())
}

fn check_version(db: &Connection, procedure: i64, version: i64) -> ApiResult<()> {
    let ok: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM procedure_versions WHERE procedure_id = ?1 AND version = ?2)",
        params![procedure, version],
        |r| r.get(0),
    )?;
    ok.then_some(())
        .ok_or_else(|| ApiError::unprocessable(format!("the procedure has no version {version}")))
}

/// Automations are created disabled unless `enabled` is sent with `confirm`; enabling one is an audited decision.
async fn create_automation(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<AutomationReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Admin)?;
    let name = r.name.clone().unwrap_or_default();
    validate_name("automation", &name)?;
    let db = s.db();
    let procedure = r
        .procedure_id
        .ok_or_else(|| ApiError::unprocessable("procedure_id is required"))?;
    let current: i64 = db
        .query_row(
            "SELECT version FROM procedures WHERE id = ?1",
            [procedure],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ApiError::unprocessable("no such procedure"))?;
    let version = r.version.unwrap_or(current);
    check_version(&db, procedure, version)?;
    let trigger = r.trigger.as_deref().unwrap_or("");
    let (interval, rule) = match trigger {
        "schedule" => match (r.interval_minutes, &r.daily_at) {
            (Some(m), None) if (5..=10_080).contains(&m) => (Some(m), None),
            (None, Some(d)) if runs::next_daily(0, d).is_some() => (None, None),
            _ => {
                return Err(ApiError::unprocessable(
                    "a schedule has interval_minutes (5–10080) or daily_at (\"HH:MM\", UTC), not both",
                ));
            }
        },
        "alert" => {
            let rule = r
                .alert_rule_id
                .ok_or_else(|| ApiError::unprocessable("alert_rule_id is required"))?;
            let ok: bool = db.query_row(
                "SELECT EXISTS (SELECT 1 FROM alert_rules WHERE id = ?1)",
                [rule],
                |r| r.get(0),
            )?;
            if !ok {
                return Err(ApiError::unprocessable("no such alert rule"));
            }
            (None, Some(rule))
        }
        _ => {
            return Err(ApiError::unprocessable(
                "trigger is \"schedule\" or \"alert\"",
            ));
        }
    };
    let allowed = classes(r.allowed_classes.as_deref().unwrap_or(&[]))?;
    let max = r.max_runs_per_hour.unwrap_or(4);
    if !(1..=60).contains(&max) {
        return Err(ApiError::unprocessable("max_runs_per_hour is 1–60"));
    }
    let cooldown = r.cooldown_minutes.unwrap_or(0);
    if !(0..=1440).contains(&cooldown) {
        return Err(ApiError::unprocessable("cooldown_minutes is 0–1440"));
    }
    let daily = r.daily_at.as_deref().filter(|_| trigger == "schedule");
    let enabled = r.enabled.unwrap_or(false);
    if enabled {
        confirmed(&r.confirm, &name)?;
    }
    let now = store::now();
    db.execute(
        "INSERT INTO automations (name, procedure_id, version, trigger, interval_minutes, alert_rule_id, allowed_classes,
             max_runs_per_hour, enabled, next_run_at, created_by, created_at, updated_at, daily_at, cooldown_minutes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12, ?13, ?14)",
        params![
            name, procedure, version, trigger, interval, rule, allowed, max, enabled,
            runs::next_schedule(now, interval, daily), a.username, now, daily, cooldown
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => {
            ApiError::conflict(format!("an automation named {name} exists"))
        }
        e => e.into(),
    })?;
    let id = db.last_insert_rowid();
    let v = load_automation(&db, id)?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "automation_create",
            target: Some(format!("automation {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!(
                "procedure {} v{version}, {trigger}, classes {allowed}, max {max}/h, enabled {enabled}",
                v["procedure"]["name"].as_str().unwrap_or("")
            )),
        },
    );
    Ok((StatusCode::CREATED, Json(v)))
}

async fn update_automation(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<AutomationReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    let db = s.db();
    let cur = load_automation(&db, id)?;
    if r.name.is_some()
        || r.procedure_id.is_some()
        || r.trigger.is_some()
        || r.alert_rule_id.is_some()
    {
        return Err(ApiError::unprocessable(
            "name, procedure, trigger and alert rule are fixed; create another automation",
        ));
    }
    let procedure = cur["procedure"]["id"].as_i64().unwrap_or(0);
    if let Some(v) = r.version {
        check_version(&db, procedure, v)?;
    }
    let daily_now = cur["daily_at"].as_str().map(str::to_string);
    if let Some(m) = r.interval_minutes
        && (cur["trigger"] != "schedule" || daily_now.is_some() || !(5..=10_080).contains(&m))
    {
        return Err(ApiError::unprocessable(
            "interval_minutes is 5–10080, for interval schedules only",
        ));
    }
    if let Some(d) = &r.daily_at
        && (daily_now.is_none() || runs::next_daily(0, d).is_none())
    {
        return Err(ApiError::unprocessable(
            "daily_at is \"HH:MM\" (UTC), for daily schedules only",
        ));
    }
    if let Some(c) = r.cooldown_minutes
        && !(0..=1440).contains(&c)
    {
        return Err(ApiError::unprocessable("cooldown_minutes is 0–1440"));
    }
    if let Some(m) = r.max_runs_per_hour
        && !(1..=60).contains(&m)
    {
        return Err(ApiError::unprocessable("max_runs_per_hour is 1–60"));
    }
    if r.enabled == Some(true) && cur["enabled"] == false {
        confirmed(&r.confirm, cur["name"].as_str().unwrap_or(""))?;
    }
    let allowed = r.allowed_classes.as_deref().map(classes).transpose()?;
    let now = store::now();
    let next = if cur["trigger"] == "schedule" {
        runs::next_schedule(
            now,
            r.interval_minutes.or(cur["interval_minutes"].as_i64()),
            r.daily_at.as_deref().or(daily_now.as_deref()),
        )
    } else {
        None
    };
    db.execute(
        "UPDATE automations SET version = coalesce(?1, version), interval_minutes = coalesce(?2, interval_minutes),
             allowed_classes = coalesce(?3, allowed_classes), max_runs_per_hour = coalesce(?4, max_runs_per_hour),
             enabled = coalesce(?5, enabled), updated_at = ?6, next_run_at = ?7,
             daily_at = coalesce(?8, daily_at), cooldown_minutes = coalesce(?9, cooldown_minutes)
         WHERE id = ?10",
        params![r.version, r.interval_minutes, allowed, r.max_runs_per_hour, r.enabled, now, next, r.daily_at, r.cooldown_minutes, id],
    )?;
    let v = load_automation(&db, id)?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "automation_update",
            target: Some(format!("automation {}", v["name"].as_str().unwrap_or(""))),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!(
                "v{}, classes {}, max {}/h, enabled {}",
                v["version"], v["allowed_classes"], v["max_runs_per_hour"], v["enabled"]
            )),
        },
    );
    Ok(Json(v))
}

async fn delete_automation(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    a.require(Role::Admin)?;
    let db = s.db();
    let v = load_automation(&db, id)?;
    db.execute("DELETE FROM automations WHERE id = ?1", [id])?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "automation_delete",
            target: Some(format!("automation {}", v["name"].as_str().unwrap_or(""))),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}
