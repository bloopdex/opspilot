//! Procedures and their runs (FR-40…42). A procedure is a named, versioned list of steps; a run is a recorded
//! state machine over one version's steps. Every decision (started, skipped and why, retried and why, failed, gave up
//! waiting) is a run event. The state lives in the database and the engine advances it from there, so a restart of
//! the control plane continues every run where it stopped.
//!
//! Authority is decided once, when a run starts: the starter's role against the highest class among the steps (a
//! typed procedure name for disruptive steps), or an automation's allowed classes. Each step is then queued with
//! that explanation; the catalog, the server's agent and the emergency stop are checked again for every step.

use crate::api::executions::{self, Authorized, Enqueued, NewExecution, Planned};
use crate::api::{ApiError, ApiResult, Role, Shared};
use crate::controls;
use crate::store::{self, Audit, audit};
use opspilot_core::actions::{self, Class};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value as J, json};

pub const MAX_STEPS: usize = 50;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum When {
    /// Only when every earlier step succeeded (or was skipped).
    #[default]
    Success,
    /// Only when an earlier step failed: recovery and notification steps.
    Failure,
    Always,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub name: String,
    /// The server's name.
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub action: String,
    /// Instead of an action: wait until this check (by name) is up, for at most `timeout_secs` (default 300; 3.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_for_check: Option<String>,
    #[serde(default = "empty_object")]
    pub params: J,
    #[serde(default)]
    pub when: When,
    /// Further attempts after a failure, 0–5.
    #[serde(default)]
    pub retries: u32,
    #[serde(default = "ten")]
    pub retry_delay_secs: u64,
    /// How long the run waits for this step's execution before it counts as failed (10–3600 s). Without it, the
    /// execution's own limits apply (queue expiry, timeout, lost-job deadline).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

fn empty_object() -> J {
    json!({})
}
fn ten() -> u64 {
    10
}

/// Checks a procedure's steps when it is saved: shape, limits, the catalog and the servers' existence. What each
/// server's agent allows is checked when a run starts (it can change).
pub fn validate_steps(db: &Connection, steps: &[Step]) -> ApiResult<()> {
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err(ApiError::unprocessable(format!(
            "a procedure has 1–{MAX_STEPS} steps"
        )));
    }
    for (i, s) in steps.iter().enumerate() {
        let at = |m: String| ApiError::unprocessable(format!("step {} ({}): {m}", i + 1, s.name));
        if s.name.trim().is_empty() || s.name.chars().count() > 80 {
            return Err(at("a step name is 1–80 characters".into()));
        }
        if let Some(check) = &s.wait_for_check {
            if !s.server.is_empty() || !s.action.is_empty() {
                return Err(at("a wait_for_check step has no server or action".into()));
            }
            if !db.query_row(
                "SELECT EXISTS (SELECT 1 FROM checks WHERE name = ?1)",
                [check],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(at(format!("no check named {check:?}")));
            }
        } else {
            actions::validate(&s.action, &s.params).map_err(at)?;
        }
        if s.retries > 5 || s.retry_delay_secs > 3600 {
            return Err(at("retries are 0–5 and retry_delay_secs 0–3600".into()));
        }
        if s.timeout_secs.is_some_and(|t| !(10..=3600).contains(&t)) {
            return Err(at("timeout_secs is 10–3600".into()));
        }
        if s.wait_for_check.is_none() {
            server_id(db, &s.server)?
                .ok_or_else(|| at(format!("no server named {:?}", s.server)))?;
        }
    }
    Ok(())
}

pub fn server_id(db: &Connection, name: &str) -> rusqlite::Result<Option<i64>> {
    db.query_row("SELECT id FROM servers WHERE name = ?1", [name], |r| {
        r.get(0)
    })
    .optional()
}

/// Who starts a run.
pub enum Starter<'a> {
    User {
        role: Role,
        confirm: Option<&'a str>,
    },
    Automation {
        id: i64,
        name: &'a str,
        allowed: Vec<Class>,
    },
}

pub struct Start<'a> {
    pub procedure_id: i64,
    /// A pinned version (automations), or the current one.
    pub version: Option<i64>,
    pub requested_by: &'a str,
    pub starter: Starter<'a>,
    pub trigger: String,
    pub reason: Option<&'a str>,
    pub incident_id: Option<i64>,
    pub dry_run: bool,
}

pub enum Started {
    DryRun(J),
    Running(i64),
    Held { run: i64, approval: i64 },
}

/// The steps of a procedure version, checked against the servers' agents now. A wait step plans no execution.
fn preflight(
    db: &Connection,
    steps: &[Step],
) -> rusqlite::Result<Vec<Result<Option<Planned>, String>>> {
    steps
        .iter()
        .map(|s| {
            if s.wait_for_check.is_some() {
                return Ok(Ok(None));
            }
            Ok(match server_id(db, &s.server)? {
                None => Err(format!("no server named {:?}", s.server)),
                Some(id) => executions::plan(db, id, &s.action, &s.params)
                    .map(Some)
                    .map_err(|e| e.message),
            })
        })
        .collect()
}

fn when_text(w: When) -> &'static str {
    match w {
        When::Success => "when every earlier step succeeded",
        When::Failure => "only if an earlier step failed",
        When::Always => "always",
    }
}

/// Starts a run (or reports what it would do, for a dry run). Refuses, with the step and the reason, when any step
/// cannot run now.
pub fn start(s: &Shared, st: Start) -> ApiResult<Started> {
    let db = s.db();
    let (name, current, requires_approval): (String, i64, bool) = db
        .query_row(
            "SELECT name, version, requires_approval FROM procedures WHERE id = ?1",
            [st.procedure_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("procedure"))?;
    let version = st.version.unwrap_or(current);
    let raw: String = db
        .query_row(
            "SELECT steps FROM procedure_versions WHERE procedure_id = ?1 AND version = ?2",
            params![st.procedure_id, version],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("procedure version"))?;
    let steps: Vec<Step> = serde_json::from_str(&raw)
        .map_err(|e| ApiError::internal(format!("stored steps are unreadable: {e}")))?;
    executions::incident_exists(&db, st.incident_id)?;
    let checks = preflight(&db, &steps)?;
    let top = checks
        .iter()
        .filter_map(|c| c.as_ref().ok().and_then(|p| p.as_ref()).map(|p| p.class))
        .max()
        .unwrap_or(Class::Observe);
    let required = controls::required_role(&db, top)?;
    let mut approval = requires_approval;
    for c in checks.iter().flatten().flatten() {
        approval |= controls::approval_required(&db, c.class)?;
    }
    let stop = controls::emergency_stop(&db)?;
    if st.dry_run {
        let items: Vec<J> = steps
            .iter()
            .zip(&checks)
            .enumerate()
            .map(|(i, (s, c))| {
                let mut v = json!({
                    "step": i + 1, "name": s.name, "server": s.server, "action": s.action,
                    "when": s.when, "would": when_text(s.when), "retries": s.retries,
                });
                match c {
                    Ok(None) => {
                        let check = s.wait_for_check.as_deref().unwrap_or("");
                        v["summary"] = json!(format!(
                            "wait up to {} s for check {check} to be up",
                            s.timeout_secs.unwrap_or(300)
                        ));
                        v["class"] = json!("observe");
                        v["ok"] = json!(true);
                    }
                    Ok(Some(p)) => {
                        v["summary"] = json!(p.summary);
                        v["class"] = json!(p.class.as_str());
                        v["impact"] = json!(p.impact);
                        v["ok"] = json!(true);
                    }
                    Err(e) => {
                        v["ok"] = json!(false);
                        v["error"] = json!(e);
                    }
                }
                v
            })
            .collect();
        let mut problems: Vec<String> = steps
            .iter()
            .zip(&checks)
            .enumerate()
            .filter_map(|(i, (s, c))| {
                c.as_ref()
                    .err()
                    .map(|e| format!("step {} ({}): {e}", i + 1, s.name))
            })
            .collect();
        if let Some(stop) = &stop {
            problems.push(format!("the emergency stop is on ({stop})"));
        }
        if let Starter::User { role, .. } = &st.starter
            && *role < required
        {
            problems.push(format!(
                "the highest class is {}, which needs the {} role (yours: {})",
                top.as_str(),
                required.as_str(),
                role.as_str()
            ));
        }
        return Ok(Started::DryRun(json!({
            "procedure": {"id": st.procedure_id, "name": name, "version": version},
            "steps": items, "highest_class": top.as_str(), "required_role": required.as_str(),
            "needs_approval": approval, "needs_confirmation": top == Class::Disruptive,
            "can_start": problems.is_empty(), "problems": problems,
            "note": "conditions are evaluated during the run; this plan assumes every step succeeds",
        })));
    }
    if let Some((i, e)) = checks
        .iter()
        .enumerate()
        .find_map(|(i, c)| c.as_ref().err().map(|e| (i, e)))
    {
        return Err(ApiError::conflict(format!(
            "step {} ({}) cannot run: {e}",
            i + 1,
            steps[i].name
        )));
    }
    if let Some(stop) = stop {
        return Err(ApiError::new(
            axum::http::StatusCode::LOCKED,
            "emergency_stop",
            format!("execution is halted by the emergency stop ({stop})"),
        ));
    }
    let decision = match &st.starter {
        Starter::User { role, confirm } => {
            if *role < required {
                return Err(ApiError::forbidden(format!(
                    "this procedure has {} steps, which need the {} role (yours: {})",
                    top.as_str(),
                    required.as_str(),
                    role.as_str()
                )));
            }
            let mut d = format!(
                "started by {} (role {} ≥ required {} for {} steps)",
                st.requested_by,
                role.as_str(),
                required.as_str(),
                top.as_str()
            );
            if top == Class::Disruptive {
                if *confirm != Some(name.as_str()) {
                    return Err(ApiError::confirmation(&name));
                }
                d.push_str("; confirmed by typing the procedure name");
            }
            d
        }
        Starter::Automation {
            name: auto,
            allowed,
            ..
        } => {
            if let Some(c) = checks
                .iter()
                .flatten()
                .flatten()
                .find(|c| !allowed.contains(&c.class))
            {
                return Err(ApiError::forbidden(format!(
                    "automation {auto} does not allow {} steps ({} on {})",
                    c.class.as_str(),
                    c.summary,
                    c.server_name
                )));
            }
            let list: Vec<&str> = allowed.iter().map(|c| c.as_str()).collect();
            format!(
                "started by automation {auto} (allowed classes: {})",
                list.join(", ")
            )
        }
    };
    // What the start authorized: every class up to the highest (a person), or the automation's allowed classes.
    let classes: Vec<Class> = match &st.starter {
        Starter::User { .. } => Class::ALL.into_iter().filter(|c| *c <= top).collect(),
        Starter::Automation { allowed, .. } => allowed.clone(),
    };
    let automation_id = match st.starter {
        Starter::Automation { id, .. } => Some(id),
        Starter::User { .. } => None,
    };
    let now = store::now();
    let reason = st
        .reason
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| r.chars().take(500).collect::<String>());
    db.execute(
        "INSERT INTO runs (procedure_id, procedure_name, version, steps, status, requested_by, trigger, reason, decision,
             incident_id, automation_id, created_at, started_at, classes)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            st.procedure_id,
            name,
            version,
            raw,
            if approval { "pending_approval" } else { "running" },
            st.requested_by,
            st.trigger,
            reason,
            decision,
            st.incident_id,
            automation_id,
            now,
            (!approval).then_some(now),
            serde_json::to_string(&classes).unwrap_or_default()
        ],
    )?;
    let run = db.last_insert_rowid();
    event(
        &db,
        run,
        None,
        "created",
        &format!("{name} v{version}: {decision}"),
        None,
    );
    if let Some(inc) = st.incident_id {
        store::incident_event(
            &db,
            inc,
            Some(st.requested_by),
            "run",
            &format!("run #{run}: procedure {name} v{version}"),
            Some(run),
        );
    }
    audit(
        &db,
        Audit {
            actor: Some(st.requested_by),
            action: "run_start",
            target: Some(format!("procedure {name}")),
            outcome: if approval { "pending" } else { "running" },
            ip: None,
            detail: Some(decision),
        },
    );
    if approval {
        db.execute(
            "INSERT INTO approvals (kind, run_id, class, summary, requested_by, required_role, status, created_at, expires_at)
             VALUES ('run', ?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
            params![
                run,
                top.as_str(),
                format!("procedure {name} v{version} ({} steps)", steps.len()),
                st.requested_by,
                required.as_str(),
                now,
                now + executions::APPROVAL_TTL_SECS
            ],
        )?;
        let approval = db.last_insert_rowid();
        event(
            &db,
            run,
            None,
            "approval",
            &format!("waiting for a second person's approval (#{approval})"),
            None,
        );
        return Ok(Started::Held { run, approval });
    }
    Ok(Started::Running(run))
}

pub fn event(
    db: &Connection,
    run: i64,
    step: Option<usize>,
    kind: &str,
    message: &str,
    execution: Option<i64>,
) {
    if let Err(e) = db.execute(
        "INSERT INTO run_events (run_id, at, step, kind, message, execution_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![run, store::now(), step.map(|s| s as i64 + 1), kind, message, execution],
    ) {
        eprintln!("opspilot-server: cannot record run #{run} event: {e}");
    }
}

struct State {
    name: String,
    version: i64,
    steps: Vec<Step>,
    step: usize,
    attempt: u32,
    execution: Option<i64>,
    step_started: Option<i64>,
    next_at: Option<i64>,
    any_failed: bool,
    requested_by: String,
    decision: String,
    incident: Option<i64>,
    /// The classes authorized at start; a step whose class differs now is refused.
    classes: Vec<Class>,
}

fn load_state(db: &Connection, id: i64) -> rusqlite::Result<Option<State>> {
    db.query_row(
        "SELECT procedure_name, version, steps, step, attempt, execution_id, step_started_at, next_at, any_failed,
                requested_by, decision, incident_id, classes
         FROM runs WHERE id = ?1 AND status = 'running'",
        [id],
        |r| {
            Ok(State {
                name: r.get(0)?,
                version: r.get(1)?,
                steps: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                step: r.get::<_, i64>(3)? as usize,
                attempt: r.get::<_, i64>(4)? as u32,
                execution: r.get(5)?,
                step_started: r.get(6)?,
                next_at: r.get(7)?,
                any_failed: r.get(8)?,
                requested_by: r.get(9)?,
                decision: r.get(10)?,
                incident: r.get(11)?,
                classes: serde_json::from_str(&r.get::<_, String>(12)?).unwrap_or_default(),
            })
        },
    )
    .optional()
}

const FINISHED: [&str; 7] = [
    "succeeded",
    "failed",
    "rejected",
    "timed_out",
    "lost",
    "cancelled",
    "expired",
];

/// An execution queued for this run that no run event mentions yet. Every recorded step execution appears in an
/// event (started, succeeded, retry or failed), so anything newer was queued but not recorded.
fn orphan_execution(db: &Connection, run: i64) -> rusqlite::Result<Option<i64>> {
    db.query_row(
        "SELECT max(id) FROM executions WHERE run_id = ?1
             AND id > coalesce((SELECT max(execution_id) FROM run_events WHERE run_id = ?1), 0)",
        [run],
        |r| r.get(0),
    )
}

/// Moves one run forward as far as it can go now. Waiting (for an execution or a retry delay) ends the call.
pub fn advance(s: &Shared, id: i64) -> rusqlite::Result<()> {
    for _ in 0..=MAX_STEPS * 2 {
        let now = store::now();
        let db = s.db();
        let Some(mut r) = load_state(&db, id)? else {
            return Ok(());
        };
        if r.execution.is_none()
            && let Some(orphan) = orphan_execution(&db, id)?
        {
            // A crash between queueing a step and recording it: adopt that execution, never queue the step twice.
            db.execute(
                "UPDATE runs SET execution_id = ?1, step_started_at = ?2, next_at = NULL WHERE id = ?3",
                params![orphan, now, id],
            )?;
            event(
                &db,
                id,
                Some(r.step),
                "started",
                &format!("execution #{orphan} recovered after a restart"),
                Some(orphan),
            );
            r.execution = Some(orphan);
            r.step_started = Some(now);
        }
        if let Some(eid) = r.execution {
            let (status, error): (String, Option<String>) = db.query_row(
                "SELECT status, error FROM executions WHERE id = ?1",
                [eid],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )?;
            let limit = r.steps.get(r.step).and_then(|s| s.timeout_secs);
            if status == "succeeded" {
                event(
                    &db,
                    id,
                    Some(r.step),
                    "succeeded",
                    &format!("execution #{eid} succeeded"),
                    Some(eid),
                );
                db.execute(
                    "UPDATE runs SET step = step + 1, attempt = 0, execution_id = NULL, next_at = NULL, step_started_at = NULL WHERE id = ?1 AND status = 'running'",
                    [id],
                )?;
            } else if FINISHED.contains(&status.as_str()) {
                let why = format!(
                    "execution #{eid} {status}{}",
                    error.map(|e| format!(": {e}")).unwrap_or_default()
                );
                fail_step(&db, id, &r, &why, Some(eid), now)?;
            } else if let (Some(limit), Some(started)) = (limit, r.step_started)
                && status == "queued"
                && now >= started + limit as i64
                // Only a job no agent has taken is given up: a taken one runs to its own end (or timeout, or `lost`),
                // so a retry or a later step never runs alongside it.
                && db.execute(
                    "UPDATE executions SET status = 'cancelled', finished_at = ?1, cancelled_by = 'procedure run',
                         error = 'the procedure step gave up waiting before the agent took it'
                     WHERE id = ?2 AND status = 'queued'",
                    params![now, eid],
                )? == 1
            {
                let why = format!("no agent took execution #{eid} within {limit} s");
                fail_step(&db, id, &r, &why, Some(eid), now)?;
            } else {
                return Ok(());
            }
            continue;
        }
        if r.next_at.is_some_and(|t| t > now) {
            return Ok(());
        }
        let Some(step) = r.steps.get(r.step).cloned() else {
            let status = if r.any_failed { "failed" } else { "succeeded" };
            if db.execute(
                "UPDATE runs SET status = ?1, finished_at = ?2 WHERE id = ?3 AND status = 'running'",
                params![status, now, id],
            )? == 1
            {
                event(&db, id, None, status, &format!("run {status}"), None);
                if status == "failed" {
                    db.execute(
                        "UPDATE automations SET cooldown_until = ?1 + 60 * cooldown_minutes
                         WHERE cooldown_minutes > 0 AND id = (SELECT automation_id FROM runs WHERE id = ?2)",
                        params![now, id],
                    )?;
                }
                if let Some(inc) = r.incident {
                    store::incident_event(&db, inc, None, "run", &format!("run #{id} ({}) {status}", r.name), Some(id));
                }
                audit(
                    &db,
                    Audit {
                        actor: Some(&r.requested_by),
                        action: "run_finish",
                        target: Some(format!("procedure {}", r.name)),
                        outcome: status,
                        ip: None,
                        detail: Some(format!("run #{id}")),
                    },
                );
            }
            return Ok(());
        };
        let skip = match step.when {
            When::Success if r.any_failed => {
                Some("an earlier step failed; it runs only when every earlier step succeeded")
            }
            When::Failure if !r.any_failed => {
                Some("no earlier step failed; it runs only after a failure")
            }
            _ => None,
        };
        if let Some(why) = skip {
            event(
                &db,
                id,
                Some(r.step),
                "skipped",
                &format!("{}: skipped because {why}", step.name),
                None,
            );
            db.execute(
                "UPDATE runs SET step = step + 1, attempt = 0, step_started_at = NULL WHERE id = ?1 AND status = 'running'",
                [id],
            )?;
            continue;
        }
        if let Some(check) = &step.wait_for_check {
            let status: Option<String> = db
                .query_row("SELECT status FROM checks WHERE name = ?1", [check], |x| {
                    x.get(0)
                })
                .optional()?;
            let limit = step.timeout_secs.unwrap_or(300) as i64;
            if status.as_deref() == Some("up") {
                event(
                    &db,
                    id,
                    Some(r.step),
                    "succeeded",
                    &format!("{}: check {check} is up", step.name),
                    None,
                );
                db.execute(
                    "UPDATE runs SET step = step + 1, attempt = 0, next_at = NULL, step_started_at = NULL WHERE id = ?1 AND status = 'running'",
                    [id],
                )?;
                continue;
            }
            match r.step_started {
                None => {
                    db.execute(
                        "UPDATE runs SET step_started_at = ?1 WHERE id = ?2",
                        params![now, id],
                    )?;
                    event(
                        &db,
                        id,
                        Some(r.step),
                        "started",
                        &format!(
                            "{}: waiting up to {limit} s for check {check} to be up",
                            step.name
                        ),
                        None,
                    );
                    return Ok(());
                }
                Some(t) if now >= t + limit => {
                    let why = format!(
                        "check {check} is {} after {limit} s",
                        status.as_deref().unwrap_or("gone")
                    );
                    fail_step(&db, id, &r, &why, None, now)?;
                    continue;
                }
                Some(_) => return Ok(()),
            }
        }
        let server = server_id(&db, &step.server)?;
        drop(db);
        let queued = match server {
            None => Err(format!("no server named {:?}", step.server)),
            Some(server_id) => executions::enqueue(
                s,
                NewExecution {
                    server_id,
                    action: &step.action,
                    params: &step.params,
                    requested_by: &r.requested_by,
                    auth: Authorized::Earlier {
                        why: format!(
                            "step {} of run #{id} ({} v{}), {}",
                            r.step + 1,
                            r.name,
                            r.version,
                            r.decision
                        ),
                        classes: r.classes.clone(),
                        server_name: None,
                    },
                    reason: Some(&step.name),
                    run_id: Some(id),
                    incident_id: r.incident,
                },
            )
            .map_err(|e| e.message),
        };
        let db = s.db();
        match queued {
            Ok(Enqueued::Queued(eid)) => {
                let attempt = if r.attempt > 0 {
                    format!(" (attempt {} of {})", r.attempt + 1, step.retries + 1)
                } else {
                    String::new()
                };
                if db.execute(
                    "UPDATE runs SET execution_id = ?1, step_started_at = ?2, next_at = NULL WHERE id = ?3 AND status = 'running'",
                    params![eid, now, id],
                )? == 0
                {
                    // Cancelled meanwhile: take the step's job back if the agent has not.
                    db.execute(
                        "UPDATE executions SET status = 'cancelled', finished_at = ?1, cancelled_by = 'procedure run',
                             error = 'the run was cancelled' WHERE id = ?2 AND status = 'queued'",
                        params![now, eid],
                    )?;
                    return Ok(());
                }
                event(
                    &db,
                    id,
                    Some(r.step),
                    "started",
                    &format!("{}: queued execution #{eid}{attempt}", step.name),
                    Some(eid),
                );
                return Ok(());
            }
            Ok(Enqueued::Held(_)) => {
                unreachable!("runs queue with earlier authorization, never held")
            }
            Err(why) => {
                let fresh = load_state(&db, id)?;
                if let Some(fresh) = fresh {
                    fail_step(
                        &db,
                        id,
                        &fresh,
                        &format!("could not queue: {why}"),
                        None,
                        now,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn fail_step(
    db: &Connection,
    id: i64,
    r: &State,
    why: &str,
    eid: Option<i64>,
    now: i64,
) -> rusqlite::Result<()> {
    let step = &r.steps[r.step];
    if r.attempt < step.retries {
        event(
            db,
            id,
            Some(r.step),
            "retry",
            &format!(
                "{}: {why}; retrying in {} s (attempt {} of {})",
                step.name,
                step.retry_delay_secs,
                r.attempt + 2,
                step.retries + 1
            ),
            eid,
        );
        db.execute(
            "UPDATE runs SET attempt = attempt + 1, execution_id = NULL, next_at = ?1, step_started_at = NULL WHERE id = ?2 AND status = 'running'",
            params![now + step.retry_delay_secs as i64, id],
        )?;
    } else {
        event(
            db,
            id,
            Some(r.step),
            "failed",
            &format!("{}: {why}", step.name),
            eid,
        );
        db.execute(
            "UPDATE runs SET step = step + 1, attempt = 0, execution_id = NULL, next_at = NULL, step_started_at = NULL, any_failed = 1
             WHERE id = ?1 AND status = 'running'",
            [id],
        )?;
    }
    Ok(())
}

/// Cancels a run: no further step starts; a step's job the agent has not taken is withdrawn.
pub fn cancel(db: &Connection, id: i64, by: &str) -> rusqlite::Result<bool> {
    let now = store::now();
    let n = db.execute(
        "UPDATE runs SET status = 'cancelled', finished_at = ?1, cancelled_by = ?2
         WHERE id = ?3 AND status IN ('running', 'pending_approval')",
        params![now, by, id],
    )?;
    if n == 1 {
        db.execute(
            "UPDATE executions SET status = 'cancelled', finished_at = ?1, cancelled_by = ?2, error = 'the run was cancelled'
             WHERE run_id = ?3 AND status = 'queued'",
            params![now, by, id],
        )?;
        db.execute(
            "UPDATE approvals SET status = 'rejected', decided_by = ?1, decided_at = ?2, note = 'the run was cancelled'
             WHERE run_id = ?3 AND status = 'pending'",
            params![by, now, id],
        )?;
        event(
            db,
            id,
            None,
            "cancelled",
            &format!("cancelled by {by}"),
            None,
        );
    }
    Ok(n == 1)
}

/// Starts an automation's procedure, within its limits: never while its previous run is active, at most
/// `max_runs_per_hour`. The outcome is recorded on the automation and in the audit log.
/// The next time a daily "HH:MM" (UTC) schedule is due, strictly after `now`. None if `at` is not HH:MM.
pub fn next_daily(now: i64, at: &str) -> Option<i64> {
    let (h, m) = at.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
    if !(0..24).contains(&h) || !(0..60).contains(&m) {
        return None;
    }
    let today = now - now.rem_euclid(86_400) + h * 3600 + m * 60;
    Some(if today > now { today } else { today + 86_400 })
}

/// The next due time of a schedule: an interval, or a daily time.
pub fn next_schedule(now: i64, interval: Option<i64>, daily: Option<&str>) -> Option<i64> {
    match (interval, daily) {
        (_, Some(d)) => next_daily(now, d),
        (Some(m), None) => Some(now + m * 60),
        (None, None) => None,
    }
}

/// The maintenance window that keeps an automation from starting: one that blocks automation on a server its
/// procedure version touches, or fleet-wide.
fn blocking_window(
    db: &Connection,
    procedure: i64,
    version: i64,
    now: i64,
) -> rusqlite::Result<Option<String>> {
    let raw: Option<String> = db
        .query_row(
            "SELECT steps FROM procedure_versions WHERE procedure_id = ?1 AND version = ?2",
            params![procedure, version],
            |r| r.get(0),
        )
        .optional()?;
    let steps: Vec<Step> = raw
        .and_then(|r| serde_json::from_str(&r).ok())
        .unwrap_or_default();
    let mut servers: Vec<Option<i64>> = vec![None];
    for s in &steps {
        if let Some(id) = server_id(db, &s.server)? {
            servers.push(Some(id));
        }
    }
    for s in servers {
        if let Some((_, name, true)) = crate::notify::maintenance(db, s, now)? {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

pub fn run_automation(
    s: &Shared,
    id: i64,
    trigger: &str,
    incident: Option<i64>,
) -> rusqlite::Result<()> {
    let now = store::now();
    let row = {
        let db = s.db();
        db.query_row(
            "SELECT name, procedure_id, version, allowed_classes, max_runs_per_hour, created_by,
                    (SELECT count(*) FROM runs WHERE automation_id = a.id AND created_at > ?2),
                    (SELECT count(*) FROM runs WHERE automation_id = a.id AND status IN ('running', 'pending_approval')),
                    cooldown_until
             FROM automations a WHERE id = ?1 AND enabled = 1",
            params![id, now - 3600],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                ))
            },
        )
        .optional()?
    };
    let Some((name, procedure, version, allowed, max, created_by, last_hour, active, cooldown)) =
        row
    else {
        return Ok(());
    };
    let window = blocking_window(&s.db(), procedure, version, now)?;
    let allowed: Vec<Class> = serde_json::from_str::<Vec<String>>(&allowed)
        .unwrap_or_default()
        .iter()
        .filter_map(|c| Class::parse(c))
        .collect();
    let result = if let Some(w) = window {
        format!("skipped: maintenance window {w} blocks automation")
    } else if let Some(until) = cooldown.filter(|u| *u > now) {
        format!(
            "skipped: cooling down after a failed run until {}",
            store::iso(until)
        )
    } else if active > 0 {
        "skipped: its previous run is still active".to_string()
    } else if last_hour >= max {
        format!("skipped: the limit of {max} runs per hour is reached")
    } else {
        let who = format!("automation:{name}");
        match start(
            s,
            Start {
                procedure_id: procedure,
                version: Some(version),
                requested_by: &who,
                starter: Starter::Automation {
                    id,
                    name: &name,
                    allowed,
                },
                trigger: trigger.into(),
                reason: Some(&format!(
                    "automation {name} ({trigger}), created by {created_by}"
                )),
                incident_id: incident,
                dry_run: false,
            },
        ) {
            Ok(Started::Running(r)) => format!("started run #{r}"),
            Ok(Started::Held { run, .. }) => format!("run #{run} waits for approval"),
            Ok(Started::DryRun(_)) => unreachable!(),
            Err(e) => format!("refused: {}", e.message),
        }
    };
    let db = s.db();
    db.execute(
        "UPDATE automations SET last_run_at = ?1, last_result = ?2 WHERE id = ?3",
        params![now, result, id],
    )?;
    audit(
        &db,
        Audit {
            actor: Some(&format!("automation:{name}")),
            action: "automation_trigger",
            target: Some(format!("automation {name}")),
            outcome: if result.starts_with("started") || result.contains("approval") {
                "ok"
            } else {
                "skipped"
            },
            ip: None,
            detail: Some(format!("{trigger}: {result}")),
        },
    );
    Ok(())
}

/// The automation loop's work for one tick: expire approvals, start due schedules, advance running runs.
pub fn tick(s: &Shared) -> rusqlite::Result<()> {
    let now = store::now();
    let due = {
        let db = s.db();
        let expired: Vec<(i64, Option<i64>)> = db
            .prepare_cached(
                "SELECT id, run_id FROM approvals WHERE status = 'pending' AND expires_at <= ?1",
            )?
            .query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (aid, run) in expired {
            db.execute(
                "UPDATE approvals SET status = 'expired', decided_at = ?1 WHERE id = ?2",
                params![now, aid],
            )?;
            if let Some(run) = run
                && db.execute(
                    "UPDATE runs SET status = 'rejected', finished_at = ?1 WHERE id = ?2 AND status = 'pending_approval'",
                    params![now, run],
                )? == 1
            {
                event(&db, run, None, "rejected", "the approval request expired; nothing ran", None);
            }
        }
        let due: Vec<(i64, Option<i64>, Option<String>)> = db
            .prepare_cached(
                "SELECT id, interval_minutes, daily_at FROM automations
                 WHERE enabled = 1 AND trigger = 'schedule' AND next_run_at IS NOT NULL AND next_run_at <= ?1",
            )?
            .query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, minutes, daily) in &due {
            // Moved first: a failing start must not retry every tick.
            db.execute(
                "UPDATE automations SET next_run_at = ?1 WHERE id = ?2",
                params![next_schedule(now, *minutes, daily.as_deref()), id],
            )?;
        }
        due
    };
    for (id, ..) in due {
        run_automation(s, id, "schedule", None)?;
    }
    let running: Vec<i64> = s
        .db()
        .prepare_cached("SELECT id FROM runs WHERE status = 'running' ORDER BY id")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in running {
        advance(s, id)?;
    }
    Ok(())
}

pub async fn engine(state: Shared) {
    let mut tick_every = tokio::time::interval(std::time::Duration::from_secs(2));
    loop {
        tick_every.tick().await;
        let s = state.clone();
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || tick(&s)).await {
            eprintln!("opspilot-server: procedure engine: {e}");
        }
    }
}
