//! Operations reports (3.0): availability per check, executions and procedure runs by outcome, and incident response
//! times over the last 1–30 days (check results are kept 30 days). JSON, or CSV for spreadsheets.

use super::{ApiError, ApiResult, Auth, Q, Shared};
use crate::store::{self, iso};
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Map, Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new().route("/reports", get(report))
}

#[derive(Deserialize)]
struct ReportQ {
    days: Option<i64>,
    format: Option<String>,
}

/// `{key: count}` of a `SELECT key, count(*) … GROUP BY key` query.
fn counts(
    db: &Connection,
    sql: &str,
    p: impl rusqlite::Params,
) -> rusqlite::Result<Map<String, J>> {
    let mut st = db.prepare(sql)?;
    let rows = st.query_map(p, |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    rows.map(|r| r.map(|(k, n)| (k, json!(n)))).collect()
}

/// `scope`: the JSON group ids of a limited user, whose runs are then only their own (`user`).
pub fn build(db: &Connection, days: i64, scope: Option<&str>, user: &str) -> ApiResult<J> {
    let to = store::now();
    let from = to - days * 86_400;
    let mut st = db.prepare(
        "SELECT c.id, c.name, count(r.at), coalesce(sum(r.ok), 0) FROM checks c
         LEFT JOIN check_results r ON r.check_id = c.id AND r.at >= ?1 AND r.at <= ?2
         GROUP BY c.id ORDER BY c.name",
    )?;
    let availability = st
        .query_map(params![from, to], |r| {
            let (samples, ok): (i64, i64) = (r.get(2)?, r.get(3)?);
            Ok(json!({
                "check": { "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)? },
                "samples": samples, "ok": ok,
                "percent": (samples > 0).then(|| (10_000 * ok / samples) as f64 / 100.0),
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let in_scope = super::server_in_scope("server_id", 3);
    let exec = |col: &str| {
        counts(
            db,
            &format!(
                "SELECT {col}, count(*) FROM executions WHERE created_at >= ?1 AND created_at <= ?2 AND {in_scope} GROUP BY {col}"
            ),
            params![from, to, scope],
        )
    };
    let by_status = exec("status")?;
    let total: i64 = by_status.values().filter_map(J::as_i64).sum();
    // Runs and incidents are fleet-wide records; a user limited to server groups sees only the runs they started.
    let runs = counts(
        db,
        "SELECT status, count(*) FROM runs WHERE created_at >= ?1 AND created_at <= ?2
             AND (?3 IS NULL OR requested_by = ?4) GROUP BY status",
        params![from, to, scope, user],
    )?;
    let (opened, resolved, mtta, mttr): (i64, i64, Option<f64>, Option<f64>) = db.query_row(
        "SELECT count(*), count(resolved_at), avg(acknowledged_at - created_at), avg(resolved_at - created_at)
         FROM incidents WHERE created_at >= ?1 AND created_at <= ?2",
        params![from, to],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    Ok(json!({
        "from": iso(from), "to": iso(to), "days": days,
        "availability": availability,
        "executions": { "total": total, "by_status": by_status, "by_class": exec("class")? },
        "runs": { "total": runs.values().filter_map(J::as_i64).sum::<i64>(), "by_status": runs },
        "incidents": {
            "opened": opened, "resolved": resolved,
            "mtta_secs": mtta.map(|s| s.round() as i64), "mttr_secs": mttr.map(|s| s.round() as i64),
        },
    }))
}

/// One CSV field: quoted, and a leading formula character neutralised so a spreadsheet shows it as text.
fn field(v: &str) -> String {
    let v = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{v}")
    } else {
        v.to_string()
    };
    format!("\"{}\"", v.replace('"', "\"\""))
}

pub fn to_csv(r: &J) -> String {
    let mut out = String::from("section,item,metric,value\n");
    let mut row = |s: &str, i: &str, m: &str, v: &J| {
        let v = match v {
            J::Null => String::new(),
            J::String(s) => s.clone(),
            v => v.to_string(),
        };
        out.push_str(&format!(
            "{},{},{},{}\n",
            field(s),
            field(i),
            field(m),
            field(&v)
        ));
    };
    row("period", "", "from", &r["from"]);
    row("period", "", "to", &r["to"]);
    for a in r["availability"].as_array().into_iter().flatten() {
        let name = a["check"]["name"].as_str().unwrap_or_default();
        for m in ["samples", "ok", "percent"] {
            row("availability", name, m, &a[m]);
        }
    }
    for (sec, key) in [
        ("executions", "by_status"),
        ("executions", "by_class"),
        ("runs", "by_status"),
    ] {
        for (k, v) in r[sec][key].as_object().into_iter().flatten() {
            row(sec, k, key, v);
        }
        row(sec, "", "total", &r[sec]["total"]);
    }
    for m in ["opened", "resolved", "mtta_secs", "mttr_secs"] {
        row("incidents", "", m, &r["incidents"][m]);
    }
    out
}

async fn report(State(s): State<Shared>, a: Auth, Q(q): Q<ReportQ>) -> ApiResult<Response> {
    let days = q.days.unwrap_or(7);
    if !(1..=30).contains(&days) {
        return Err(ApiError::bad_request("days must be 1–30"));
    }
    let db = s.db();
    let scope = a.scope(&db)?;
    let r = build(&db, days, scope.as_deref(), &a.username)?;
    Ok(match q.format.as_deref().unwrap_or("json") {
        "json" => Json(r).into_response(),
        "csv" => (
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"opspilot-report.csv\"",
                ),
            ],
            to_csv(&r),
        )
            .into_response(),
        _ => return Err(ApiError::bad_request("format is json or csv")),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn csv_fields_are_quoted_and_never_formulas() {
        assert_eq!(super::field("a\"b,c"), "\"a\"\"b,c\"");
        assert_eq!(super::field("=HYPERLINK(1)"), "\"'=HYPERLINK(1)\"");
        assert_eq!(super::field("-1"), "\"'-1\"");
    }
}
