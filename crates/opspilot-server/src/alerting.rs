//! Alert rules (FR-23): a metric over a threshold for a duration, a check down, an agent offline. One alert fires
//! per (rule, subject) until the condition clears; its start and end are its history. A firing alert can open an
//! incident (or join the open one of the same rule and subject) and trigger the rule's enabled automations.
//! 3.0: an active maintenance window suppresses new alerts on the servers it covers; transitions are queued to the
//! rule's notification channels; an alert whose affected resources overlap an open incident joins that incident
//! (correlation through the dependency graph, FR-53).

use crate::api::Shared;
use crate::engine;
use crate::graph;
use crate::notify;
use crate::runs;
use crate::store::{self, Audit, audit};
use rusqlite::{Connection, OptionalExtension, params};

pub const EVERY_SECS: u64 = 15;

pub struct Rule {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub server_id: Option<i64>,
    pub metric: Option<String>,
    pub op: Option<String>,
    pub threshold: Option<f64>,
    pub for_secs: i64,
    pub check_id: Option<i64>,
    pub severity: String,
    pub open_incident: bool,
}

/// The value of a metric in a `metrics` row, as SQL.
fn metric_sql(m: &str) -> &'static str {
    match m {
        "cpu" => "cpu",
        "memory" => "100.0 * mem_used / max(mem_total, 1)",
        "disk" => "100.0 * disk_used / max(disk_total, 1)",
        "swap" => "CASE WHEN swap_total > 0 THEN 100.0 * swap_used / swap_total ELSE 0 END",
        _ => "load1",
    }
}

/// One subject's state under a rule: Some(true) firing, Some(false) clear, None unknown (keep the current state).
pub struct Observation {
    pub subject: String,
    pub server_id: Option<i64>,
    pub firing: Option<bool>,
    pub value: Option<f64>,
    pub message: String,
}

fn servers_in_scope(
    db: &Connection,
    r: &Rule,
) -> rusqlite::Result<Vec<(i64, String, Option<i64>)>> {
    db.prepare_cached(
        "SELECT id, name, last_seen FROM servers WHERE agent_id IS NOT NULL AND revoked_at IS NULL
         AND (?1 IS NULL OR id = ?1) ORDER BY id",
    )?
    .query_map([r.server_id], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)))?
    .collect()
}

pub fn observe(db: &Connection, r: &Rule, now: i64) -> rusqlite::Result<Vec<Observation>> {
    let mut out = vec![];
    match r.kind.as_str() {
        "metric" => {
            let (metric, op, thr) = (
                r.metric.as_deref().unwrap_or("cpu"),
                r.op.as_deref().unwrap_or(">"),
                r.threshold.unwrap_or(0.0),
            );
            let expr = metric_sql(metric);
            for (id, name, _) in servers_in_scope(db, r)? {
                // Samples in the window; for a window of 0 the latest minute decides.
                let window = r.for_secs.max(60);
                let (n, lo, hi, oldest): (i64, Option<f64>, Option<f64>, Option<i64>) = db.query_row(
                    &format!(
                        "SELECT count(*), min(v), max(v), min(at) FROM (SELECT at, {expr} AS v FROM metrics
                         WHERE server_id = ?1 AND at > ?2 AND at <= ?3)"
                    ),
                    params![id, now - window, now],
                    |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?)),
                )?;
                let latest: Option<f64> = db
                    .query_row(
                        &format!("SELECT {expr} FROM metrics WHERE server_id = ?1 AND at > ?2 ORDER BY at DESC LIMIT 1"),
                        params![id, now - 60],
                        |x| x.get(0),
                    )
                    .optional()?;
                let breach = |v: f64| if op == ">" { v > thr } else { v < thr };
                // The whole window must be covered (one heartbeat of slack) and every sample in it must breach.
                let covered = r.for_secs == 0 || oldest.is_some_and(|o| o <= now - r.for_secs + 20);
                let all = if op == ">" {
                    lo.is_some_and(breach)
                } else {
                    hi.is_some_and(breach)
                };
                let firing = if n > 0 && covered && all && latest.is_some() {
                    Some(true)
                } else if latest.is_some_and(|v| !breach(v)) {
                    Some(false)
                } else {
                    None
                };
                let unit = if metric == "load1" { "" } else { " %" };
                let dur = if r.for_secs > 0 {
                    format!(" for {} min", r.for_secs / 60)
                } else {
                    String::new()
                };
                out.push(Observation {
                    subject: format!("server {name}"),
                    server_id: Some(id),
                    firing,
                    value: latest,
                    message: format!(
                        "{metric} {} on {name} ({op} {thr}{unit}{dur})",
                        latest.map_or("unknown".into(), |v| format!("{v:.1}{unit}"))
                    ),
                });
            }
        }
        "check" => {
            if let Some((name, status, err, server)) = db
                .query_row(
                    "SELECT name, status, last_error, server_id FROM checks WHERE id = ?1",
                    [r.check_id],
                    |x| {
                        Ok((
                            x.get::<_, String>(0)?,
                            x.get::<_, String>(1)?,
                            x.get::<_, Option<String>>(2)?,
                            x.get(3)?,
                        ))
                    },
                )
                .optional()?
            {
                out.push(Observation {
                    subject: format!("check {name}"),
                    server_id: server,
                    firing: match status.as_str() {
                        "down" => Some(true),
                        "up" => Some(false),
                        _ => None,
                    },
                    value: None,
                    message: format!(
                        "check {name} is {status}{}",
                        err.map(|e| format!(": {e}")).unwrap_or_default()
                    ),
                });
            }
        }
        _ => {
            for (id, name, last_seen) in servers_in_scope(db, r)? {
                let status = engine::agent_status(true, false, last_seen, now);
                out.push(Observation {
                    subject: format!("server {name}"),
                    server_id: Some(id),
                    firing: match status {
                        "offline" => Some(true),
                        "online" => Some(false),
                        _ => None,
                    },
                    value: None,
                    message: format!(
                        "the agent on {name} is {status}{}",
                        last_seen
                            .map(|t| format!(" (last heartbeat {} s ago)", now - t))
                            .unwrap_or_default()
                    ),
                });
            }
        }
    }
    Ok(out)
}

pub fn rules(db: &Connection) -> rusqlite::Result<Vec<Rule>> {
    db.prepare_cached(
        "SELECT id, name, kind, server_id, metric, op, threshold, for_secs, check_id, severity, open_incident
         FROM alert_rules WHERE enabled = 1 ORDER BY id",
    )?
    .query_map([], |x| {
        Ok(Rule {
            id: x.get(0)?,
            name: x.get(1)?,
            kind: x.get(2)?,
            server_id: x.get(3)?,
            metric: x.get(4)?,
            op: x.get(5)?,
            threshold: x.get(6)?,
            for_secs: x.get(7)?,
            check_id: x.get(8)?,
            severity: x.get(9)?,
            open_incident: x.get(10)?,
        })
    })?
    .collect()
}

/// Opens an incident; the resources on `server` and their dependents are recorded as affected.
pub fn open_incident(
    db: &Connection,
    title: &str,
    severity: &str,
    by: &str,
    summary: &str,
    server: Option<i64>,
) -> rusqlite::Result<i64> {
    db.execute(
        "INSERT INTO incidents (title, severity, status, summary, opened_by, created_at) VALUES (?1, ?2, 'open', ?3, ?4, ?5)",
        params![title, severity, summary, by, store::now()],
    )?;
    let id = db.last_insert_rowid();
    if let Some(server) = server {
        for r in graph::impact(db, server, None)? {
            db.execute(
                "INSERT OR IGNORE INTO incident_resources (incident_id, resource_id) VALUES (?1, ?2)",
                params![id, r["id"].as_i64()],
            )?;
        }
    }
    store::incident_event(
        db,
        id,
        Some(by),
        "opened",
        &format!("opened: {title}"),
        None,
    );
    Ok(id)
}

/// An alert that began firing: (rule, alert, message, incident).
pub type Fired = (i64, i64, String, Option<i64>);

/// The unresolved incident whose affected resources overlap those of a server, with the shared names.
fn correlated(db: &Connection, server: Option<i64>) -> rusqlite::Result<Option<(i64, String)>> {
    let Some(server) = server else {
        return Ok(None);
    };
    let ids: Vec<i64> = graph::impact(db, server, None)?
        .iter()
        .filter_map(|r| r["id"].as_i64())
        .collect();
    if ids.is_empty() {
        return Ok(None);
    }
    let list = serde_json::to_string(&ids).unwrap_or_default();
    db.query_row(
        "SELECT ir.incident_id, group_concat(r.name, ', ') FROM incident_resources ir
         JOIN incidents i ON i.id = ir.incident_id JOIN resources r ON r.id = ir.resource_id
         WHERE i.status <> 'resolved' AND ir.resource_id IN (SELECT value FROM json_each(?1))
         GROUP BY ir.incident_id ORDER BY ir.incident_id DESC LIMIT 1",
        [list],
        |x| Ok((x.get(0)?, x.get(1)?)),
    )
    .optional()
}

fn payload(
    event: &str,
    r: &Rule,
    alert: i64,
    o: &Observation,
    incident: Option<i64>,
    link: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "event": event, "alert": alert, "rule": r.name, "subject": o.subject, "severity": r.severity,
        "message": o.message, "value": o.value, "incident": incident, "at": store::iso(store::now()),
        "link": link.map(|l| format!("{}/alerts", l.trim_end_matches('/'))),
    })
}

/// One evaluation of every enabled rule. Returns the alerts that started firing, as (rule, alert, incident).
/// `link` is the dashboard's public URL, for notifications.
pub fn evaluate(db: &Connection, now: i64, link: Option<&str>) -> rusqlite::Result<Vec<Fired>> {
    let mut fired = vec![];
    for r in rules(db)? {
        for o in observe(db, &r, now)? {
            let open: Option<(i64, Option<i64>)> = db
                .query_row(
                    "SELECT id, incident_id FROM alerts WHERE rule_id = ?1 AND subject = ?2 AND status = 'firing'",
                    params![r.id, o.subject],
                    |x| Ok((x.get(0)?, x.get(1)?)),
                )
                .optional()?;
            match (o.firing, open) {
                (Some(true), None) if notify::maintenance(db, o.server_id, now)?.is_some() => {}
                (Some(true), None) => {
                    db.execute(
                        "INSERT INTO alerts (rule_id, rule_name, subject, server_id, severity, status, message, value, started_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, 'firing', ?6, ?7, ?8)",
                        params![r.id, r.name, o.subject, o.server_id, r.severity, o.message, o.value, now],
                    )?;
                    let alert = db.last_insert_rowid();
                    let mut incident = None;
                    if r.open_incident {
                        let existing: Option<i64> = db
                            .query_row(
                                "SELECT a.incident_id FROM alerts a JOIN incidents i ON i.id = a.incident_id
                                 WHERE a.rule_id = ?1 AND a.subject = ?2 AND i.status <> 'resolved' ORDER BY a.id DESC LIMIT 1",
                                params![r.id, o.subject],
                                |x| x.get(0),
                            )
                            .optional()?;
                        let joined = match existing {
                            Some(_) => None,
                            None => correlated(db, o.server_id)?,
                        };
                        let id = match (existing, &joined) {
                            (Some(i), _) => i,
                            (None, Some((i, _))) => *i,
                            (None, None) => open_incident(
                                db,
                                &format!("{}: {}", r.name, o.subject),
                                &r.severity,
                                &format!("alert:{}", r.name),
                                &o.message,
                                o.server_id,
                            )?,
                        };
                        db.execute(
                            "UPDATE alerts SET incident_id = ?1 WHERE id = ?2",
                            params![id, alert],
                        )?;
                        // An incident is at least as severe as any alert in it: a critical alert never hides in a
                        // minor incident.
                        let rank = "CASE ?1 WHEN 'critical' THEN 3 WHEN 'major' THEN 2 ELSE 1 END";
                        let raised = db.execute(
                            &format!(
                                "UPDATE incidents SET severity = ?1 WHERE id = ?2
                                 AND {rank} > CASE severity WHEN 'critical' THEN 3 WHEN 'major' THEN 2 ELSE 1 END"
                            ),
                            params![r.severity, id],
                        )?;
                        if raised > 0 {
                            store::incident_event(
                                db,
                                id,
                                None,
                                "severity",
                                &format!("severity raised to {} by alert #{alert}", r.severity),
                                Some(alert),
                            );
                        }
                        store::incident_event(
                            db,
                            id,
                            None,
                            "alert",
                            &format!(
                                "alert #{alert} firing: {}{}",
                                o.message,
                                joined
                                    .as_ref()
                                    .map(|(_, shared)| format!(
                                        " (correlated: it affects {shared})"
                                    ))
                                    .unwrap_or_default()
                            ),
                            Some(alert),
                        );
                        incident = Some(id);
                    }
                    audit(
                        db,
                        Audit {
                            actor: None,
                            action: "alert_firing",
                            target: Some(format!("rule {}", r.name)),
                            outcome: &r.severity,
                            ip: None,
                            detail: Some(o.message.clone()),
                        },
                    );
                    notify::queue_alert(
                        db,
                        r.id,
                        alert,
                        "firing",
                        &payload("firing", &r, alert, &o, incident, link),
                    )?;
                    fired.push((r.id, alert, o.message, incident));
                }
                (Some(false), Some((alert, incident))) => {
                    db.execute(
                        "UPDATE alerts SET status = 'resolved', resolved_at = ?1, value = ?2 WHERE id = ?3",
                        params![now, o.value, alert],
                    )?;
                    if let Some(i) = incident {
                        store::incident_event(
                            db,
                            i,
                            None,
                            "alert",
                            &format!("alert #{alert} resolved: {}", o.message),
                            Some(alert),
                        );
                    }
                    notify::queue_alert(
                        db,
                        r.id,
                        alert,
                        "resolved",
                        &payload("resolved", &r, alert, &o, incident, link),
                    )?;
                    audit(
                        db,
                        Audit {
                            actor: None,
                            action: "alert_resolved",
                            target: Some(format!("rule {}", r.name)),
                            outcome: "resolved",
                            ip: None,
                            detail: Some(o.message),
                        },
                    );
                }
                (Some(true), Some((alert, _))) => {
                    db.execute(
                        "UPDATE alerts SET value = ?1, message = ?2 WHERE id = ?3",
                        params![o.value, o.message, alert],
                    )?;
                }
                _ => {}
            }
        }
    }
    Ok(fired)
}

/// One alerting pass: evaluate every rule, then start the enabled automations of the rules that began firing.
pub fn tick(s: &Shared) -> rusqlite::Result<usize> {
    let fired = evaluate(&s.db(), store::now(), s.settings.public_url.as_deref())?;
    for (rule, alert, message, incident) in &fired {
        let autos: Vec<i64> = s
            .db()
            .prepare_cached("SELECT id FROM automations WHERE enabled = 1 AND trigger = 'alert' AND alert_rule_id = ?1")?
            .query_map([rule], |x| x.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for a in autos {
            runs::run_automation(s, a, &format!("alert #{alert}: {message}"), *incident)?;
        }
    }
    Ok(fired.len())
}

pub async fn engine(state: Shared) {
    let mut every = tokio::time::interval(std::time::Duration::from_secs(EVERY_SECS));
    loop {
        every.tick().await;
        let s = state.clone();
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || tick(&s)).await {
            eprintln!("opspilot-server: alerting: {e}");
        }
    }
}
