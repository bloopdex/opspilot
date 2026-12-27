//! 2.0 behaviour over real HTTP: procedures and runs, approvals, automations, alerts, incidents and dependencies.
//! The engines' loops are not running in these tests; each test drives `runs::tick` and `alerting::tick` itself, so
//! every step of a run is observed.

use super::tests_e2e::*;
use crate::{alerting, runs, store};
use opspilot_core::protocol::ResultStatus;
use serde_json::{Value, json};

fn user(srv: &Srv, c: &mut Client, name: &str, role: &str) -> Client {
    let (s, v) = c.post(
        "/api/v1/users",
        json!({"username": name, "role": role, "password": "initial password 1"}),
    );
    assert_eq!(s, 201, "{v}");
    let mut x = Client::new(&srv.base);
    assert_eq!(
        x.post(
            "/api/v1/auth/login",
            json!({"username": name, "password": "initial password 1"})
        )
        .0,
        200
    );
    assert_eq!(
        x.post(
            "/api/v1/auth/password",
            json!({"current_password": "initial password 1", "new_password": "a new password 2"})
        )
        .0,
        204
    );
    x
}

fn status_step(name: &str, when: &str) -> Value {
    json!({"name": name, "server": "app-1", "action": "service.status", "params": {"unit": "app.service"}, "when": when})
}

fn kinds(run: &Value) -> Vec<String> {
    run["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn procedures_run_as_recorded_state_machines() {
    let srv = start();
    let mut c = admin(&srv);
    let (_, a) = enrolled(&srv, &mut c, "app-1");
    let tick = || runs::tick(&srv.state).unwrap();
    let steps = json!([
        status_step("check", "success"),
        {"name": "restart", "server": "app-1", "action": "service.restart", "params": {"unit": "app.service"},
         "retries": 1, "retry_delay_secs": 0},
        status_step("diagnose", "failure"),
        status_step("report", "always"),
    ]);
    // Steps are checked when saved.
    let (s, v) = c.post(
        "/api/v1/procedures",
        json!({"name": "bad", "steps": [{"name": "x", "server": "app-1", "action": "shell.exec"}]}),
    );
    assert_eq!(s, 422, "{v}");
    let (s, v) = c.post("/api/v1/procedures", json!({"name": "bad", "steps": [{"name": "x", "server": "nope", "action": "service.status", "params": {"unit": "a"}}]}));
    assert!(
        s == 422
            && v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("no server named"),
        "{v}"
    );
    let (s, p) = c.post(
        "/api/v1/procedures",
        json!({"name": "recover-app", "steps": steps}),
    );
    assert_eq!(s, 201, "{p}");
    let pid = p["id"].as_i64().unwrap();
    // A dry run explains the plan and queues nothing.
    let (s, plan) = c.post(
        &format!("/api/v1/procedures/{pid}/runs"),
        json!({"dry_run": true}),
    );
    assert_eq!(s, 200, "{plan}");
    assert_eq!(
        (
            plan["highest_class"].as_str(),
            plan["needs_confirmation"].as_bool(),
            plan["can_start"].as_bool()
        ),
        (Some("disruptive"), Some(true), Some(true))
    );
    assert_eq!(plan["steps"][2]["would"], "only if an earlier step failed");
    assert!(a.poll().is_none());
    // Disruptive steps need the procedure's name typed.
    let (s, v) = c.post(&format!("/api/v1/procedures/{pid}/runs"), json!({}));
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (428, Some("confirmation_required"))
    );
    let (s, run) = c.post(
        &format!("/api/v1/procedures/{pid}/runs"),
        json!({"confirm": "recover-app", "reason": "app is down"}),
    );
    assert_eq!((s, run["status"].as_str()), (201, Some("running")), "{run}");
    let rid = run["id"].as_i64().unwrap();
    // Step 1 succeeds; step 2 fails twice (one retry); the failure step runs; "always" runs; the run failed.
    let done = |status: ResultStatus| {
        tick();
        let job = a.poll().expect("a step's job");
        assert_eq!(a.finish(&job.job, status, "out").0, 200);
        job.job.action
    };
    assert_eq!(done(ResultStatus::Succeeded), "service.status");
    assert_eq!(done(ResultStatus::Failed), "service.restart");
    assert_eq!(done(ResultStatus::Failed), "service.restart");
    assert_eq!(done(ResultStatus::Succeeded), "service.status");
    assert_eq!(done(ResultStatus::Succeeded), "service.status");
    tick();
    let (_, r) = c.get(&format!("/api/v1/runs/{rid}"));
    assert_eq!(r["status"], "failed", "{r}");
    assert_eq!(
        kinds(&r),
        [
            "created",
            "started",
            "succeeded",
            "started",
            "retry",
            "started",
            "failed",
            "started",
            "succeeded",
            "started",
            "succeeded",
            "failed"
        ]
    );
    assert!(
        r["events"][4]["message"]
            .as_str()
            .unwrap()
            .contains("retrying in 0 s (attempt 2 of 2)"),
        "{r}"
    );
    let restart = &r["executions"][1];
    let (_, e) = c.get(&format!("/api/v1/executions/{}", restart["id"]));
    let decision = e["decision"].as_str().unwrap();
    assert!(
        decision.contains(&format!("step 2 of run #{rid} (recover-app v1)"))
            && decision.contains("confirmed by typing the procedure name"),
        "{decision}"
    );
    assert_eq!(e["run_id"], rid);
    // When everything succeeds the failure step is skipped, with the reason.
    let (_, run2) = c.post(
        &format!("/api/v1/procedures/{pid}/runs"),
        json!({"confirm": "recover-app"}),
    );
    for _ in 0..3 {
        tick();
        let job = a.poll().unwrap();
        a.finish(&job.job, ResultStatus::Succeeded, "");
    }
    tick();
    let (_, r2) = c.get(&format!("/api/v1/runs/{}", run2["id"]));
    assert_eq!(r2["status"], "succeeded", "{r2}");
    assert!(
        r2["events"]
            .to_string()
            .contains("diagnose: skipped because no earlier step failed"),
        "{r2}"
    );
    // A new version does not change past runs.
    let (s, p2) = c.call(
        "PUT",
        &format!("/api/v1/procedures/{pid}"),
        Some(json!({"steps": [status_step("only", "success")]})),
    );
    assert_eq!((s, p2["version"].as_i64()), (200, Some(2)), "{p2}");
    assert_eq!(
        c.get(&format!("/api/v1/runs/{rid}")).1["procedure"]["version"],
        1
    );
    let (_, v1) = c.get(&format!("/api/v1/procedures/{pid}?version=1"));
    assert_eq!(v1["steps"].as_array().unwrap().len(), 4);
    // Operators run procedures but do not write them; a cancelled run starts nothing more.
    let mut op = user(&srv, &mut c, "op", "operator");
    assert_eq!(
        op.post(
            "/api/v1/procedures",
            json!({"name": "x", "steps": [status_step("a", "success")]})
        )
        .0,
        403
    );
    let (s, run3) = op.post(&format!("/api/v1/procedures/{pid}/runs"), json!({}));
    assert_eq!(s, 201, "{run3}");
    tick();
    assert_eq!(
        op.post(&format!("/api/v1/runs/{}/cancel", run3["id"]), json!({}))
            .0,
        200
    );
    let (_, r3) = c.get(&format!("/api/v1/runs/{}", run3["id"]));
    assert_eq!(
        (
            r3["status"].as_str(),
            r3["executions"][0]["status"].as_str()
        ),
        (Some("cancelled"), Some("cancelled"))
    );
    assert!(a.poll().is_none(), "the withdrawn job is not delivered");
}

#[test]
fn approvals_need_a_second_person() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, a) = enrolled(&srv, &mut c, "app-1");
    let (s, p) = c.call(
        "PUT",
        "/api/v1/system/policy",
        Some(json!({"approval": {"operate": true}})),
    );
    assert_eq!(
        (s, p["approval"]["operate"].as_bool()),
        (200, Some(true)),
        "{p}"
    );
    let start = json!({"server_id": id, "action": "service.start", "params": {"unit": "app.service"}, "reason": "deploy"});
    let (s, held) = c.post("/api/v1/executions", start.clone());
    assert_eq!(
        (s, held["approval"]["status"].as_str()),
        (202, Some("pending")),
        "{held}"
    );
    assert!(a.poll().is_none(), "nothing is queued before approval");
    let aid = held["approval"]["id"].as_i64().unwrap();
    let (s, v) = c.post(&format!("/api/v1/approvals/{aid}/approve"), json!({}));
    assert!(
        s == 403
            && v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("another person"),
        "{v}"
    );
    let mut op = user(&srv, &mut c, "op", "operator");
    let mut boss = user(&srv, &mut c, "boss", "admin");
    // Approving needs the class's required role: raised to admin, an operator may not approve.
    let (s, _) = c.call(
        "PUT",
        "/api/v1/system/policy",
        Some(json!({"required_role": {"operate": "admin"}})),
    );
    assert_eq!(s, 200);
    let (_, held2) = c.post("/api/v1/executions", start.clone());
    let aid2 = held2["approval"]["id"].as_i64().unwrap();
    assert_eq!(
        op.post(&format!("/api/v1/approvals/{aid2}/approve"), json!({}))
            .0,
        403
    );
    let (s, ok) = boss.post(
        &format!("/api/v1/approvals/{aid2}/approve"),
        json!({"note": "go"}),
    );
    assert_eq!((s, ok["status"].as_str()), (200, Some("approved")), "{ok}");
    let (_, e) = c.get(&format!("/api/v1/executions/{}", ok["execution_id"]));
    let d = e["decision"].as_str().unwrap();
    assert!(
        d.contains("requested by admin") && d.contains("approved by boss (admin)"),
        "{d}"
    );
    assert_eq!(e["requested_by"], "admin");
    assert_eq!(a.poll().unwrap().job.action, "service.start");
    // Decided requests cannot be decided again; the requester may withdraw their own.
    assert_eq!(
        boss.post(&format!("/api/v1/approvals/{aid2}/approve"), json!({}))
            .0,
        409
    );
    let (s, w) = c.post(&format!("/api/v1/approvals/{aid}/reject"), json!({}));
    assert_eq!((s, w["status"].as_str()), (200, Some("rejected")));
    // A procedure that requires approval waits, then runs once approved.
    let (_, p) = c.post("/api/v1/procedures", json!({"name": "check-app", "requires_approval": true, "steps": [status_step("a", "success")]}));
    let (s, held) = c.post(&format!("/api/v1/procedures/{}/runs", p["id"]), json!({}));
    assert_eq!(
        (s, held["run"]["status"].as_str()),
        (202, Some("pending_approval")),
        "{held}"
    );
    runs::tick(&srv.state).unwrap();
    assert!(a.poll().is_none());
    let (s, _) = boss.post(
        &format!("/api/v1/approvals/{}/approve", held["approval"]["id"]),
        json!({}),
    );
    assert_eq!(s, 200);
    runs::tick(&srv.state).unwrap();
    assert_eq!(a.poll().unwrap().job.action, "service.status");
    let (_, pending) = c.get("/api/v1/approvals?status=pending");
    assert_eq!(pending["items"].as_array().unwrap().len(), 0);
}

#[test]
fn automations_run_only_within_their_policy() {
    let srv = start();
    let mut c = admin(&srv);
    let (_, a) = enrolled(&srv, &mut c, "app-1");
    let (_, p) = c.post(
        "/api/v1/procedures",
        json!({"name": "status", "steps": [status_step("a", "success")]}),
    );
    let (_, d) = c.post(
        "/api/v1/procedures",
        json!({"name": "restart", "steps": [{"name": "r", "server": "app-1", "action": "service.restart", "params": {"unit": "app.service"}}]}),
    );
    let mut op = user(&srv, &mut c, "op", "operator");
    let auto = |name: &str, pid: &Value, classes: Value| json!({"name": name, "procedure_id": pid, "trigger": "schedule", "interval_minutes": 5, "allowed_classes": classes});
    assert_eq!(
        op.post(
            "/api/v1/automations",
            auto("x", &p["id"], json!(["observe"]))
        )
        .0,
        403
    );
    let (s, at) = c.post(
        "/api/v1/automations",
        auto("every-5", &p["id"], json!(["observe"])),
    );
    assert_eq!(
        (s, at["enabled"].as_bool(), at["version"].as_i64()),
        (201, Some(false), Some(1)),
        "{at}"
    );
    let due = |id: &Value| {
        srv.state
            .db()
            .execute(
                "UPDATE automations SET next_run_at = 0 WHERE id = ?1",
                [id.as_i64().unwrap()],
            )
            .unwrap();
        runs::tick(&srv.state).unwrap();
    };
    due(&at["id"]);
    assert!(a.poll().is_none(), "a disabled automation never runs");
    let (s, _) = c.call(
        "PUT",
        &format!("/api/v1/automations/{}", at["id"]),
        Some(json!({"enabled": true})),
    );
    assert_eq!(s, 428, "enabling needs the automation's name typed");
    let (s, _) = c.call(
        "PUT",
        &format!("/api/v1/automations/{}", at["id"]),
        Some(json!({"enabled": true, "confirm": "every-5"})),
    );
    assert_eq!(s, 200);
    due(&at["id"]);
    let (_, list) = c.get("/api/v1/runs");
    let run = &list["items"][0];
    assert_eq!(run["requested_by"], "automation:every-5");
    assert!(
        run["decision"]
            .as_str()
            .unwrap()
            .contains("started by automation every-5 (allowed classes: observe)"),
        "{run}"
    );
    assert_eq!(a.poll().unwrap().job.action, "service.status");
    // Its previous run is still active: the next due time is skipped, with the reason.
    due(&at["id"]);
    let (_, at2) = c.get(&format!("/api/v1/automations/{}", at["id"]));
    assert_eq!(
        at2["last_result"],
        "skipped: its previous run is still active"
    );
    // A procedure with a class the automation does not allow is refused before anything runs.
    let (_, bad) = c.post(
        "/api/v1/automations",
        auto("restarts", &d["id"], json!(["observe", "operate"])),
    );
    c.call(
        "PUT",
        &format!("/api/v1/automations/{}", bad["id"]),
        Some(json!({"enabled": true, "confirm": "restarts"})),
    );
    due(&bad["id"]);
    let (_, bad2) = c.get(&format!("/api/v1/automations/{}", bad["id"]));
    assert!(
        bad2["last_result"]
            .as_str()
            .unwrap()
            .contains("does not allow disruptive steps"),
        "{bad2}"
    );
    assert!(a.poll().is_none());
    // Editing the procedure does not change what the automation runs: it stays pinned.
    c.call(
        "PUT",
        &format!("/api/v1/procedures/{}", p["id"]),
        Some(json!({"steps": [status_step("b", "success")]})),
    );
    assert_eq!(
        c.get(&format!("/api/v1/automations/{}", at["id"])).1["version"],
        1
    );
}

#[test]
fn alerts_open_incidents_and_impact_is_explained() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, a) = enrolled(&srv, &mut c, "app-1");
    // api runs on app-1 as app.service; shop depends on api.
    let (_, api) = c.post(
        "/api/v1/resources",
        json!({"name": "api", "kind": "application", "server_id": id, "unit": "app.service"}),
    );
    let (_, shop) = c.post(
        "/api/v1/resources",
        json!({"name": "shop", "kind": "external"}),
    );
    let (s, _) = c.post(
        "/api/v1/dependencies",
        json!({"resource_id": shop["id"], "depends_on": api["id"]}),
    );
    assert_eq!(s, 201);
    let (s, v) = c.post(
        "/api/v1/dependencies",
        json!({"resource_id": api["id"], "depends_on": shop["id"]}),
    );
    assert!(
        s == 422 && v["error"]["message"].as_str().unwrap().contains("cycle"),
        "{v}"
    );
    let (_, imp) = c.get(&format!(
        "/api/v1/impact?server_id={id}&action=service.restart&unit=app.service"
    ));
    let names: Vec<&str> = imp["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["api", "shop"], "{imp}");
    assert!(
        c.get(&format!(
            "/api/v1/impact?server_id={id}&action=service.status&unit=app.service"
        ))
        .1["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (_, e) = c.post(
        "/api/v1/executions",
        json!({"server_id": id, "action": "service.restart", "params": {"unit": "app.service"}, "confirm": "app-1"}),
    );
    assert!(
        e["decision"].as_str().unwrap().contains(
            "may affect: api (runs on app-1 as app.service), shop (depends on api (configured))"
        ),
        "{e}"
    );
    // The heartbeat reported 12.5 % CPU: a rule at 10 % fires once, opens an incident with the affected resources.
    let (s, rule) = c.post(
        "/api/v1/alert-rules",
        json!({"name": "cpu-high", "kind": "metric", "metric": "cpu", "op": ">", "threshold": 10, "severity": "major", "open_incident": true}),
    );
    assert_eq!(s, 201, "{rule}");
    let (_, p) = c.post(
        "/api/v1/procedures",
        json!({"name": "diagnose", "steps": [status_step("a", "success")]}),
    );
    let (_, au) = c.post(
        "/api/v1/automations",
        json!({"name": "on-cpu", "procedure_id": p["id"], "trigger": "alert", "alert_rule_id": rule["id"], "allowed_classes": ["observe"], "enabled": true, "confirm": "on-cpu"}),
    );
    assert_eq!(alerting::tick(&srv.state).unwrap(), 1);
    assert_eq!(
        alerting::tick(&srv.state).unwrap(),
        0,
        "one alert per rule and subject"
    );
    let (_, alerts) = c.get("/api/v1/alerts?status=firing");
    let alert = &alerts["items"][0];
    assert_eq!(alerts["items"].as_array().unwrap().len(), 1);
    assert!(
        alert["message"]
            .as_str()
            .unwrap()
            .starts_with("cpu 12.5 % on app-1"),
        "{alert}"
    );
    let inc = alert["incident_id"].as_i64().unwrap();
    let (_, i) = c.get(&format!("/api/v1/incidents/{inc}"));
    let res: Vec<&str> = i["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(res, ["api", "shop"], "{i}");
    // The alert's automation started a run linked to the incident.
    assert_eq!(i["runs"].as_array().unwrap().len(), 1, "{i}");
    assert!(
        c.get(&format!("/api/v1/automations/{}", au["id"])).1["last_result"]
            .as_str()
            .unwrap()
            .starts_with("started run")
    );
    runs::tick(&srv.state).unwrap();
    assert_eq!(
        a.poll().unwrap().job.action,
        "service.restart",
        "the earlier manual request is first"
    );
    // Notes, acknowledgement, resolution: all on the timeline.
    assert_eq!(
        c.post(
            &format!("/api/v1/incidents/{inc}/notes"),
            json!({"message": "looking"})
        )
        .0,
        201
    );
    assert_eq!(
        c.post(
            &format!("/api/v1/incidents/{inc}/status"),
            json!({"status": "acknowledged"})
        )
        .0,
        200
    );
    let (_, i) = c.post(
        &format!("/api/v1/incidents/{inc}/status"),
        json!({"status": "resolved"}),
    );
    let tl: Vec<&str> = i["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        tl,
        [
            "opened",
            "alert",
            "run",
            "execution",
            "note",
            "status",
            "status"
        ],
        "{i}"
    );
    // Raising the threshold ends the alert; a new evaluation does not fire it again.
    let mut r2 = rule.clone();
    for k in [
        "id",
        "server",
        "check",
        "created_by",
        "created_at",
        "firing",
    ] {
        r2.as_object_mut().unwrap().remove(k);
    }
    r2["threshold"] = json!(50);
    let (s, v) = c.call(
        "PUT",
        &format!("/api/v1/alert-rules/{}", rule["id"]),
        Some(r2),
    );
    assert_eq!(s, 200, "{v}");
    assert_eq!(alerting::tick(&srv.state).unwrap(), 0);
    assert!(
        c.get("/api/v1/alerts?status=firing").1["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (_, o) = c.get("/api/v1/overview");
    assert_eq!(o["incidents"].as_array().unwrap().len(), 0, "{o}");
}

#[test]
fn runs_continue_after_a_restart() {
    let srv = start();
    let mut c = admin(&srv);
    let (_, a) = enrolled(&srv, &mut c, "app-1");
    let (_, p) = c.post(
        "/api/v1/procedures",
        json!({"name": "two", "steps": [status_step("a", "success"), status_step("b", "success")]}),
    );
    let (_, run) = c.post(&format!("/api/v1/procedures/{}/runs", p["id"]), json!({}));
    runs::tick(&srv.state).unwrap();
    let job = a.poll().unwrap();
    // A second control plane on the same database (the first one's memory is not used) finishes the run.
    let fresh = restart(&srv);
    a.finish(&job.job, ResultStatus::Succeeded, "");
    runs::tick(&fresh).unwrap();
    // A crash between queueing step b and recording it: the next tick adopts that execution instead of queueing again.
    let id = run["id"].as_i64().unwrap();
    fresh
        .db()
        .execute_batch(&format!(
            "UPDATE runs SET execution_id = NULL WHERE id = {id};
             DELETE FROM run_events WHERE run_id = {id} AND kind = 'started' AND step = 2;"
        ))
        .unwrap();
    runs::tick(&fresh).unwrap();
    let count: i64 = fresh
        .db()
        .query_row(
            "SELECT count(*) FROM executions WHERE run_id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 2, "step b was queued once");
    let job2 = a.poll().unwrap();
    assert!(a.poll().is_none());
    a.finish(&job2.job, ResultStatus::Succeeded, "");
    runs::tick(&fresh).unwrap();
    let status: String = fresh
        .db()
        .query_row(
            "SELECT status FROM runs WHERE id = ?1",
            [run["id"].as_i64().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(status, "succeeded");
    assert!(store::now() > 0);
}

/// Findings of the 2.0 security review, kept fixed.
#[test]
fn authority_cannot_be_borrowed_or_doubled() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, a) = enrolled(&srv, &mut c, "app-1");
    let mut op = user(&srv, &mut c, "op", "operator");

    // An alert rule that triggers an automation is the admin's: an operator cannot fire it by editing the rule.
    let rule = json!({"name": "cpu", "kind": "metric", "metric": "cpu", "op": ">", "threshold": 99.0, "severity": "major"});
    let (_, r) = op.post("/api/v1/alert-rules", rule.clone());
    let (_, p) = c.post(
        "/api/v1/procedures",
        json!({"name": "check", "steps": [status_step("a", "success")]}),
    );
    let (s, _) = c.post(
        "/api/v1/automations",
        json!({"name": "on-cpu", "procedure_id": p["id"], "trigger": "alert", "alert_rule_id": r["id"], "allowed_classes": ["observe"]}),
    );
    assert_eq!(s, 201);
    let mut lowered = rule.clone();
    lowered["threshold"] = json!(-1.0);
    let path = format!("/api/v1/alert-rules/{}", r["id"]);
    assert_eq!(op.call("PUT", &path, Some(lowered.clone())).0, 403);
    assert_eq!(op.call("DELETE", &path, None).0, 403);
    assert_eq!(c.call("PUT", &path, Some(lowered)).0, 200);

    // A step's timeout never re-runs a job the agent already took.
    let (_, slow) = c.post(
        "/api/v1/procedures",
        json!({"name": "slow", "steps": [{"name": "s", "server": "app-1", "action": "service.status",
            "params": {"unit": "app.service"}, "timeout_secs": 10, "retries": 2, "retry_delay_secs": 0}]}),
    );
    let (_, run) = c.post(
        &format!("/api/v1/procedures/{}/runs", slow["id"]),
        json!({}),
    );
    runs::tick(&srv.state).unwrap();
    let job = a.poll().unwrap();
    srv.state
        .db()
        .execute(
            "UPDATE runs SET step_started_at = step_started_at - 100 WHERE id = ?1",
            [run["id"].as_i64().unwrap()],
        )
        .unwrap();
    runs::tick(&srv.state).unwrap();
    assert!(a.poll().is_none(), "no second job while the first runs");
    a.finish(&job.job, ResultStatus::Succeeded, "");
    runs::tick(&srv.state).unwrap();
    let (_, done) = c.get(&format!("/api/v1/runs/{}", run["id"]));
    assert_eq!(done["status"], "succeeded", "{done}");

    // An approval runs with its requester's current standing: a disabled requester's request does not run.
    c.call(
        "PUT",
        "/api/v1/system/policy",
        Some(json!({"approval": {"operate": true}})),
    );
    let (s, held) = op.post(
        "/api/v1/executions",
        json!({"server_id": id, "action": "service.start", "params": {"unit": "app.service"}}),
    );
    assert_eq!(s, 202, "{held}");
    let (_, users) = c.get("/api/v1/users");
    let uid = users["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "op")
        .unwrap()["id"]
        .clone();
    assert_eq!(
        c.call(
            "PATCH",
            &format!("/api/v1/users/{uid}"),
            Some(json!({"disabled": true}))
        )
        .0,
        200
    );
    let aid = held["approval"]["id"].as_i64().unwrap();
    let (s, v) = c.post(&format!("/api/v1/approvals/{aid}/approve"), json!({}));
    assert!(
        s == 403
            && v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("can no longer"),
        "{v}"
    );
    assert!(a.poll().is_none(), "nothing ran");
}
