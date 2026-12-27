//! 3.0 behaviour over real HTTP: notification channels delivered to a real local endpoint, maintenance windows,
//! alert correlation, wait-for-check steps, daily schedules and cooldowns, group scopes, agent key rotation, the
//! minimum agent version and reports. As in tests_v2, each test drives the engines' ticks itself.

use super::tests_e2e::*;
use crate::{alerting, notify, runs, store};
use opspilot_core::protocol::ResultStatus;
use opspilot_core::sign::{self, Signer};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::sync::mpsc;

pub(super) fn user(srv: &Srv, c: &mut Client, name: &str, role: &str) -> (i64, Client) {
    let (s, v) = c.post(
        "/api/v1/users",
        json!({"username": name, "role": role, "password": "initial password 1"}),
    );
    assert_eq!(s, 201, "{v}");
    let mut x = Client::new(&srv.base);
    x.post(
        "/api/v1/auth/login",
        json!({"username": name, "password": "initial password 1"}),
    );
    let (s, _) = x.post(
        "/api/v1/auth/password",
        json!({"current_password": "initial password 1", "new_password": "a new password 2"}),
    );
    assert_eq!(s, 204);
    (v["id"].as_i64().unwrap(), x)
}

/// A local HTTP endpoint answering 200 to every request, handing over each request (head and body).
fn receiver() -> (String, mpsc::Receiver<String>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { break };
            let mut data = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = c.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&data).into_owned();
                if let Some(h) = text.find("\r\n\r\n") {
                    let len = text[..h]
                        .lines()
                        .find_map(|l| {
                            let l = l.to_ascii_lowercase();
                            l.strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if data.len() >= h + 4 + len {
                        break;
                    }
                }
            }
            let _ =
                c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            if tx
                .send(String::from_utf8_lossy(&data).into_owned())
                .is_err()
            {
                break;
            }
        }
    });
    (url, rx)
}

fn received(rx: &mpsc::Receiver<String>) -> String {
    rx.recv_timeout(std::time::Duration::from_secs(5))
        .expect("a delivered notification")
}

pub(super) fn sql(srv: &Srv, q: &str) {
    srv.state.db().execute(q, []).unwrap();
}

#[test]
fn notifications_reach_channels_and_maintenance_quiets_alerts() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, _a) = enrolled(&srv, &mut c, "app-1");
    let (_, mut op) = user(&srv, &mut c, "op", "operator");
    let (url, rx) = receiver();
    let hook = format!("{url}/hook?token=s3cret-token");
    // Channels are admin-only; the URL is sealed at rest and never shown again.
    let ch = json!({"name": "ops", "kind": "webhook", "url": hook, "min_severity": "minor"});
    assert_eq!(op.post("/api/v1/channels", ch.clone()).0, 403);
    let (s, v) = c.post(
        "/api/v1/channels",
        json!({"name": "x", "kind": "webhook", "url": "file:///etc/passwd"}),
    );
    assert_eq!(s / 100, 4, "{v}");
    let (s, chan) = c.post("/api/v1/channels", ch);
    assert_eq!(s, 201, "{chan}");
    assert!(!chan.to_string().contains("s3cret"), "{chan}");
    let sealed: Vec<u8> = srv
        .state
        .db()
        .query_row("SELECT url_sealed FROM channels", [], |r| r.get(0))
        .unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains("s3cret"));
    // A test message reaches the endpoint.
    assert_eq!(
        c.post(&format!("/api/v1/channels/{}/test", chan["id"]), json!({}))
            .0,
        202
    );
    assert_eq!(notify::tick(&srv.state).unwrap(), 1);
    let got = received(&rx);
    assert!(
        got.starts_with("POST /hook?token=s3cret-token") && got.contains("\"event\":\"test\""),
        "{got}"
    );
    // A rule routed to the channel notifies on firing and on resolution.
    let (s, rule) = c.post(
        "/api/v1/alert-rules",
        json!({"name": "cpu-high", "kind": "metric", "metric": "cpu", "op": ">", "threshold": 10,
               "severity": "major", "channels": [chan["id"]]}),
    );
    assert_eq!(s, 201, "{rule}");
    assert_eq!(rule["channels"], json!([chan["id"]]));
    assert_eq!(alerting::tick(&srv.state).unwrap(), 1);
    assert_eq!(notify::tick(&srv.state).unwrap(), 1);
    let got = received(&rx);
    assert!(
        got.contains("\"event\":\"firing\"") && got.contains("\"rule\":\"cpu-high\""),
        "{got}"
    );
    let (_, n) = op.get("/api/v1/notifications");
    assert_eq!(n["items"][0]["status"], "sent", "{n}");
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
        Some(r2.clone()),
    );
    assert_eq!((s, &v["channels"]), (200, &json!([chan["id"]])), "{v}");
    alerting::tick(&srv.state).unwrap();
    assert_eq!(notify::tick(&srv.state).unwrap(), 1);
    assert!(received(&rx).contains("\"event\":\"resolved\""));

    // A maintenance window on the server holds new alerts back; ending it lets them fire.
    let (s, m) = op.post(
        "/api/v1/maintenance",
        json!({"name": "patching", "server_id": id, "duration_minutes": 60, "reason": "kernel"}),
    );
    assert_eq!(s, 201, "{m}");
    let (_, o) = op.get("/api/v1/overview");
    assert_eq!(o["maintenance"][0]["name"], "patching", "{o}");
    r2["threshold"] = json!(10);
    c.call(
        "PUT",
        &format!("/api/v1/alert-rules/{}", rule["id"]),
        Some(r2),
    );
    assert_eq!(alerting::tick(&srv.state).unwrap(), 0, "suppressed");
    assert_eq!(
        op.call("DELETE", &format!("/api/v1/maintenance/{}", m["id"]), None)
            .0,
        204
    );
    assert_eq!(alerting::tick(&srv.state).unwrap(), 1);

    // An endpoint that does not answer: the notification is retried later, not lost or reported sent.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
    let (_, ch2) = c.post(
        "/api/v1/channels",
        json!({"name": "dead", "kind": "slack", "url": format!("http://127.0.0.1:{port}/x")}),
    );
    c.post(&format!("/api/v1/channels/{}/test", ch2["id"]), json!({}));
    c.post(&format!("/api/v1/channels/{}/test", ch2["id"]), json!({}));
    notify::tick(&srv.state).unwrap();
    // The second message for the same dead channel waits for the next pass instead of another timeout.
    let untried: i64 = srv
        .state
        .db()
        .query_row(
            "SELECT count(*) FROM notifications WHERE channel_id = ?1 AND attempts = 0",
            [ch2["id"].as_i64().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(untried, 1);
    let (st, attempts, err): (String, i64, Option<String>) = srv
        .state
        .db()
        .query_row(
            "SELECT status, attempts, last_error FROM notifications WHERE channel_id = ?1 AND attempts > 0",
            [ch2["id"].as_i64().unwrap()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((st.as_str(), attempts), ("pending", 1));
    assert!(err.is_some());
    let _ = rx.try_recv();
}

#[test]
fn alerts_on_shared_resources_join_one_incident() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, _a) = enrolled(&srv, &mut c, "app-1");
    c.post(
        "/api/v1/resources",
        json!({"name": "api", "kind": "application", "server_id": id, "unit": "app.service"}),
    );
    for (name, metric, threshold) in [("cpu-high", "cpu", 10), ("mem-high", "memory", 10)] {
        let (s, v) = c.post(
            "/api/v1/alert-rules",
            json!({"name": name, "kind": "metric", "metric": metric, "op": ">", "threshold": threshold,
                   "severity": "major", "open_incident": true}),
        );
        assert_eq!(s, 201, "{v}");
    }
    assert_eq!(alerting::tick(&srv.state).unwrap(), 2);
    let (_, alerts) = c.get("/api/v1/alerts?status=firing");
    let incidents: Vec<i64> = alerts["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["incident_id"].as_i64().unwrap())
        .collect();
    assert_eq!(incidents.len(), 2);
    assert_eq!(incidents[0], incidents[1], "{alerts}");
    let (_, i) = c.get(&format!("/api/v1/incidents/{}", incidents[0]));
    assert!(i.to_string().contains("correlated: it affects api"), "{i}");
    // Health: the simulated agent reports app.service failed, so api is down and what depends on it is degraded.
    let (_, shop) = c.post(
        "/api/v1/resources",
        json!({"name": "shop", "kind": "external"}),
    );
    let (_, edge) = c.post(
        "/api/v1/resources",
        json!({"name": "edge", "kind": "external"}),
    );
    let api_id = c.get("/api/v1/resources").1["items"][0]["id"].clone();
    c.post(
        "/api/v1/dependencies",
        json!({"resource_id": shop["id"], "depends_on": api_id}),
    );
    c.post(
        "/api/v1/dependencies",
        json!({"resource_id": edge["id"], "depends_on": shop["id"]}),
    );
    let (_, rs) = c.get("/api/v1/resources");
    let health = |name: &str| {
        let r = rs["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap();
        (
            r["health"]["status"].as_str().unwrap().to_string(),
            r["health"]["reason"].as_str().unwrap().to_string(),
        )
    };
    assert_eq!(
        health("api"),
        ("down".into(), "app.service failed on app-1".into())
    );
    assert_eq!(
        health("shop"),
        ("degraded".into(), "depends on api, which is down".into())
    );
    assert_eq!(
        health("edge"),
        (
            "degraded".into(),
            "depends on shop, which is degraded".into()
        )
    );
}

#[test]
fn wait_steps_daily_schedules_cooldowns_and_blocking_windows() {
    let srv = start();
    let mut c = admin(&srv);
    let (_, a) = enrolled(&srv, &mut c, "app-1");
    let tick = || runs::tick(&srv.state).unwrap();
    let (s, chk) = c.post(
        "/api/v1/checks",
        json!({"name": "web", "kind": "tcp", "target": "127.0.0.1:9"}),
    );
    assert_eq!(s, 201, "{chk}");
    let status = json!({"name": "s", "server": "app-1", "action": "service.status", "params": {"unit": "app.service"}});
    let (s, v) = c.post(
        "/api/v1/procedures",
        json!({"name": "bad", "steps": [{"name": "w", "wait_for_check": "nope"}]}),
    );
    assert_eq!(s, 422, "{v}");
    let (s, p) = c.post(
        "/api/v1/procedures",
        json!({"name": "after-web", "steps": [{"name": "w", "wait_for_check": "web", "timeout_secs": 30}, status]}),
    );
    assert_eq!(s, 201, "{p}");
    let pid = p["id"].as_i64().unwrap();
    let (_, plan) = c.post(
        &format!("/api/v1/procedures/{pid}/runs"),
        json!({"dry_run": true}),
    );
    assert!(
        plan.to_string().contains("for check web to be up"),
        "{plan}"
    );
    // The wait holds the run until the check is up, then the next step runs.
    let (_, run) = c.post(&format!("/api/v1/procedures/{pid}/runs"), json!({}));
    tick();
    tick();
    assert!(a.poll().is_none(), "still waiting");
    sql(&srv, "UPDATE checks SET status = 'up'");
    tick();
    tick();
    let job = a.poll().expect("the step after the wait");
    a.finish(&job.job, ResultStatus::Succeeded, "");
    tick();
    let (_, r) = c.get(&format!("/api/v1/runs/{}", run["id"]));
    assert_eq!(r["status"], "succeeded", "{r}");
    // A check that never comes up fails the step after its timeout.
    sql(&srv, "UPDATE checks SET status = 'down'");
    let (_, run) = c.post(&format!("/api/v1/procedures/{pid}/runs"), json!({}));
    tick();
    tick();
    sql(
        &srv,
        "UPDATE runs SET step_started_at = step_started_at - 60 WHERE status = 'running'",
    );
    tick();
    let (_, r) = c.get(&format!("/api/v1/runs/{}", run["id"]));
    assert_eq!(r["status"], "failed", "{r}");

    // Daily schedules: exactly one of interval or time, and a real time of day.
    let (_, sp) = c.post(
        "/api/v1/procedures",
        json!({"name": "status", "steps": [{"name": "s", "server": "app-1", "action": "service.status", "params": {"unit": "app.service"}}]}),
    );
    let auto = |extra: Value| {
        let mut v = json!({"name": "nightly", "procedure_id": sp["id"], "trigger": "schedule",
                           "allowed_classes": ["observe"], "enabled": true, "confirm": "nightly"});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    for bad in [
        json!({"daily_at": "03:30", "interval_minutes": 60}),
        json!({"daily_at": "25:00"}),
        json!({"daily_at": "03:30", "cooldown_minutes": 5000}),
        json!({}),
    ] {
        let (s, v) = c.post("/api/v1/automations", auto(bad.clone()));
        assert_eq!(s, 422, "{bad} {v}");
    }
    let (s, au) = c.post(
        "/api/v1/automations",
        auto(json!({"daily_at": "03:30", "cooldown_minutes": 30})),
    );
    assert_eq!(s, 201, "{au}");
    let next = runs::next_daily(store::now(), "03:30").unwrap();
    assert_eq!(au["next_run_at"], store::iso(next));
    assert!(store::iso(next).ends_with("T03:30:00Z"));
    let aid = au["id"].as_i64().unwrap();
    let last = |c: &mut Client| {
        c.get(&format!("/api/v1/automations/{aid}")).1["last_result"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    // A failed automated run starts the cooldown; the next due time is skipped.
    sql(&srv, "UPDATE automations SET next_run_at = 0");
    tick();
    assert!(last(&mut c).starts_with("started run"), "{}", last(&mut c));
    tick();
    let job = a.poll().expect("the automated step");
    a.finish(&job.job, ResultStatus::Failed, "");
    tick();
    let (_, au) = c.get(&format!("/api/v1/automations/{aid}"));
    assert!(au["cooldown_until"].is_string(), "{au}");
    sql(&srv, "UPDATE automations SET next_run_at = 0");
    tick();
    assert!(
        last(&mut c).starts_with("skipped: cooling down"),
        "{}",
        last(&mut c)
    );
    // A blocking maintenance window covering the procedure's server skips it too.
    sql(
        &srv,
        "UPDATE automations SET next_run_at = 0, cooldown_until = NULL",
    );
    let (s, _) = c.post(
        "/api/v1/maintenance",
        json!({"name": "freeze", "duration_minutes": 30}),
    );
    assert_eq!(s, 201);
    tick();
    assert!(
        last(&mut c).starts_with("skipped: maintenance window freeze"),
        "{}",
        last(&mut c)
    );
    assert!(a.poll().is_none());
}

#[test]
fn group_scoped_users_see_only_their_servers() {
    let srv = start();
    let mut c = admin(&srv);
    let (app, _a) = enrolled(&srv, &mut c, "app-1");
    let (db1, _b) = enrolled(&srv, &mut c, "db-1");
    let (_, ga) = c.post("/api/v1/groups", json!({"name": "apps"}));
    let (_, gb) = c.post("/api/v1/groups", json!({"name": "dbs"}));
    for (s, g) in [(app, &ga), (db1, &gb)] {
        let (st, v) = c.call(
            "PATCH",
            &format!("/api/v1/servers/{s}"),
            Some(json!({"group_id": g["id"]})),
        );
        assert_eq!(st, 200, "{v}");
    }
    let restart_db =
        json!({"server_id": db1, "action": "service.status", "params": {"unit": "app.service"}});
    c.post("/api/v1/executions", restart_db.clone());
    let (uid, mut op) = user(&srv, &mut c, "op", "operator");
    let limit = |c: &mut Client, groups: Value| {
        let (s, v) = c.call(
            "PATCH",
            &format!("/api/v1/users/{uid}"),
            Some(json!({"groups": groups})),
        );
        assert_eq!(s, 200, "{v}");
        v
    };
    assert_eq!(
        c.call(
            "PATCH",
            &format!("/api/v1/users/{uid}"),
            Some(json!({"groups": [999]}))
        )
        .0,
        422
    );
    let v = limit(&mut c, json!([ga["id"]]));
    assert_eq!(v["groups"], json!([ga["id"]]), "{v}");
    let names = |op: &mut Client| -> Vec<String> {
        op.get("/api/v1/servers").1["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(names(&mut op), ["app-1"]);
    assert_eq!(op.get(&format!("/api/v1/servers/{db1}")).0, 404);
    assert_eq!(op.get(&format!("/api/v1/servers/{db1}/metrics")).0, 404);
    assert_eq!(op.post("/api/v1/executions", restart_db).0, 404);
    let (_, ex) = op.get("/api/v1/executions");
    assert!(ex["items"].as_array().unwrap().is_empty(), "{ex}");
    let (_, o) = op.get("/api/v1/overview");
    assert!(!o.to_string().contains("db-1"), "{o}");
    let (_, rep) = op.get("/api/v1/reports?days=7");
    assert_eq!(rep["executions"]["total"], 0, "{rep}");
    assert_eq!(c.get("/api/v1/reports?days=7").1["executions"]["total"], 1);
    // An empty list still limits (to nothing); only null lifts the limit.
    limit(&mut c, json!([]));
    assert!(names(&mut op).is_empty());
    limit(&mut c, Value::Null);
    assert_eq!(names(&mut op), ["app-1", "db-1"]);
}

#[test]
fn agent_keys_rotate_only_when_an_admin_asks() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, mut a) = enrolled(&srv, &mut c, "app-1");
    let (_, mut op) = user(&srv, &mut c, "op", "operator");
    let (new, new_pkcs8) = Signer::generate();
    let rotate = |a: &SimAgent, k: &Signer| {
        a.post(
            "/agent/v1/rotate",
            &json!({"public_key": sign::b64(&k.public_key())}),
        )
    };
    assert_eq!(rotate(&a, &new).0, 409, "not requested");
    assert_eq!(a.heartbeat(POLICY).1["rotate_key"], false);
    assert_eq!(
        op.post(&format!("/api/v1/servers/{id}/rotate-key"), json!({}))
            .0,
        403
    );
    let (s, v) = c.post(&format!("/api/v1/servers/{id}/rotate-key"), json!({}));
    assert!(
        s == 200 && v["agent"]["key_rotation_requested_at"].is_string(),
        "{v}"
    );
    assert_eq!(a.heartbeat(POLICY).1["rotate_key"], true);
    let (s, v) = a.post("/agent/v1/rotate", &json!({"public_key": "c2hvcnQ="}));
    assert_eq!(s, 400, "{v}");
    // Signed with the old key, the new key replaces it.
    let (s, v) = rotate(&a, &new);
    assert_eq!(s, 200, "{v}");
    let old = std::mem::replace(&mut a.key, new);
    let nonce = opspilot_core::hex(&crate::crypto::random_bytes::<16>());
    let (s, _) = a.raw(
        "/agent/v1/heartbeat",
        &json!({}),
        store::now(),
        &nonce,
        Some(&old),
    );
    assert_eq!(s, 401, "the old key no longer works");
    let (s, hb) = a.heartbeat(POLICY);
    assert_eq!((s, &hb["rotate_key"]), (200, &json!(false)), "{hb}");
    // Repeated with the new key (an agent restarted mid-rotation), it confirms without a new request.
    let same = Signer::from_pkcs8(&new_pkcs8).unwrap();
    assert_eq!(rotate(&a, &same).0, 200);
    let (_, sv) = c.get(&format!("/api/v1/servers/{id}"));
    assert!(
        sv["agent"]["key_rotated_at"].is_string()
            && sv["agent"]["key_rotation_requested_at"].is_null(),
        "{sv}"
    );
    // Asking again is not a way to swap in a key without the agent: the agent still has to sign the request.
    assert_eq!(rotate(&a, &old).0, 409);
}

#[test]
fn old_agents_are_flagged_and_reports_export() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, _a) = enrolled(&srv, &mut c, "app-1");
    let policy = |c: &mut Client, v: &str| {
        c.call(
            "PUT",
            "/api/v1/system/policy",
            Some(json!({"min_agent_version": v})),
        )
    };
    assert_eq!(policy(&mut c, "3.0").0, 400);
    let (s, p) = policy(&mut c, "3.0.0");
    assert_eq!((s, &p["min_agent_version"]), (200, &json!("3.0.0")), "{p}");
    // The simulated agent reports version "test": unknown versions cannot be shown to meet the minimum.
    assert_eq!(
        c.get(&format!("/api/v1/servers/{id}")).1["agent"]["outdated"],
        true
    );
    let (_, o) = c.get("/api/v1/overview");
    assert!(
        o["attention"]
            .to_string()
            .contains("older than the minimum 3.0.0"),
        "{o}"
    );
    policy(&mut c, "");
    assert_eq!(
        c.get(&format!("/api/v1/servers/{id}")).1["agent"]["outdated"],
        false
    );

    let (s, e) = c.post(
        "/api/v1/executions",
        json!({"server_id": id, "action": "service.status", "params": {"unit": "app.service"}}),
    );
    assert_eq!(s, 201, "{e}");
    c.post(
        "/api/v1/checks",
        json!({"name": "web", "kind": "tcp", "target": "127.0.0.1:9"}),
    );
    let (s, r) = c.get("/api/v1/reports?days=30");
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["executions"]["by_class"]["observe"], 1, "{r}");
    assert_eq!(c.get("/api/v1/reports?days=31").0, 400);
    assert_eq!(c.get("/api/v1/reports?format=xml").0, 400);
    let (s, csv) = c.get("/api/v1/reports?format=csv");
    let csv = csv.as_str().unwrap_or_default().to_string();
    assert_eq!(s, 200);
    assert!(csv.starts_with("section,item,metric,value\n"), "{csv}");
    assert!(
        csv.contains("\"executions\",\"observe\",\"by_class\",\"1\""),
        "{csv}"
    );
    assert!(
        csv.contains("\"availability\",\"web\",\"samples\",\"0\""),
        "{csv}"
    );
}

/// The 3.0 security review's findings, each as a behaviour.
#[test]
fn review_findings_stay_fixed() {
    let srv = start();
    let mut c = admin(&srv);
    let (app, _a) = enrolled(&srv, &mut c, "app-1");
    let (db1, _b) = enrolled(&srv, &mut c, "db-1");
    let (_, ga) = c.post("/api/v1/groups", json!({"name": "apps"}));
    c.call(
        "PATCH",
        &format!("/api/v1/servers/{app}"),
        Some(json!({"group_id": ga["id"]})),
    );
    let (uid, mut op) = user(&srv, &mut c, "op", "operator");
    let (_, mut op2) = user(&srv, &mut c, "op2", "operator");
    c.call(
        "PATCH",
        &format!("/api/v1/users/{uid}"),
        Some(json!({"groups": [ga["id"]]})),
    );

    // Maintenance: no fleet-wide window and no automation blocking without the admin role; scope applies; only the
    // creator or an admin ends a window.
    let window = |c: &mut Client, body: Value| c.post("/api/v1/maintenance", body);
    assert_eq!(
        window(&mut op2, json!({"name": "all", "duration_minutes": 60})).0,
        403
    );
    assert_eq!(
        window(
            &mut op2,
            json!({"name": "b", "server_id": db1, "duration_minutes": 60, "block_automation": true})
        )
        .0,
        403
    );
    assert_eq!(
        window(
            &mut op,
            json!({"name": "x", "server_id": db1, "duration_minutes": 60})
        )
        .0,
        404
    );
    assert_eq!(
        window(
            &mut op,
            json!({"name": "x", "group_id": 999, "duration_minutes": 60})
        )
        .0,
        404
    );
    let (s, w) = window(
        &mut op,
        json!({"name": "mine", "server_id": app, "duration_minutes": 60}),
    );
    assert_eq!(s, 201, "{w}");
    let (_, theirs) = window(
        &mut op2,
        json!({"name": "theirs", "server_id": db1, "duration_minutes": 60}),
    );
    assert_eq!(
        op.call(
            "DELETE",
            &format!("/api/v1/maintenance/{}", theirs["id"]),
            None
        )
        .0,
        403
    );
    let (_, list) = op.get("/api/v1/maintenance");
    let names: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["mine"],
        "a limited user sees only windows on their servers"
    );
    assert_eq!(
        op.call("DELETE", &format!("/api/v1/maintenance/{}", w["id"]), None)
            .0,
        204
    );
    let (s, adm) = window(&mut c, json!({"name": "freeze", "duration_minutes": 5}));
    assert_eq!(s, 201);
    let blocks: bool = srv
        .state
        .db()
        .query_row(
            "SELECT block_automation FROM maintenance WHERE id = ?1",
            [adm["id"].as_i64().unwrap()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(blocks, "an admin's window blocks automations by default");

    // Alert rules: a limited user manages only rules on their servers, and does not see the others.
    let rule = |server: Value| json!({"name": "r", "kind": "metric", "metric": "cpu", "op": ">", "threshold": 99, "severity": "minor", "server_id": server});
    assert_eq!(op.post("/api/v1/alert-rules", rule(json!(db1))).0, 404);
    assert_eq!(op.post("/api/v1/alert-rules", rule(Value::Null)).0, 403);
    let (_, other) = c.post("/api/v1/alert-rules", json!({"name": "db-cpu", "kind": "metric", "metric": "cpu", "op": ">", "threshold": 99, "severity": "minor", "server_id": db1}));
    assert_eq!(
        op.call(
            "DELETE",
            &format!("/api/v1/alert-rules/{}", other["id"]),
            None
        )
        .0,
        404
    );
    assert!(
        op.get("/api/v1/alert-rules").1["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(op.post("/api/v1/alert-rules", rule(json!(app))).0, 201);

    // Correlation raises the incident's severity; a limited user sees only their servers' alerts in it.
    let (_, api) = c.post(
        "/api/v1/resources",
        json!({"name": "api", "kind": "application", "server_id": app}),
    );
    let (_, dbr) = c.post(
        "/api/v1/resources",
        json!({"name": "db", "kind": "database", "server_id": db1}),
    );
    c.post(
        "/api/v1/dependencies",
        json!({"resource_id": api["id"], "depends_on": dbr["id"]}),
    );
    let (_, inc) = c.post(
        "/api/v1/incidents",
        json!({"title": "slow", "severity": "minor", "resource_ids": [api["id"]]}),
    );
    // End the windows above (they would quiet the alert); the simulated agent reports 12.5 % CPU.
    for w in [&theirs, &adm] {
        assert_eq!(
            c.call("DELETE", &format!("/api/v1/maintenance/{}", w["id"]), None)
                .0,
            204
        );
    }
    let (_, ch) = c.post(
        "/api/v1/channels",
        json!({"name": "hook", "kind": "webhook", "url": "http://127.0.0.1:9/h"}),
    );
    let (st, v) = c.post("/api/v1/alert-rules", json!({"name": "db-cpu-hot", "kind": "metric", "metric": "cpu", "op": ">", "threshold": 10, "server_id": db1, "severity": "critical", "open_incident": true, "channels": [ch["id"]]}));
    assert_eq!(st, 201, "{v}");
    assert_eq!(alerting::tick(&srv.state).unwrap(), 1);
    // The notification about db-1 is in the log, but not for a user limited to app-1; viewers see no channels.
    assert_eq!(
        c.get("/api/v1/notifications").1["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        op.get("/api/v1/notifications").1["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (_, mut viewer) = user(&srv, &mut c, "v", "viewer");
    assert_eq!(viewer.get("/api/v1/channels").0, 403);
    let (_, i) = c.get(&format!("/api/v1/incidents/{}", inc["id"]));
    assert_eq!(i["severity"], "critical", "{i}");
    assert!(
        i["timeline"]
            .to_string()
            .contains("severity raised to critical"),
        "{i}"
    );
    assert_eq!(i["alerts"].as_array().unwrap().len(), 1);
    let (_, i) = op.get(&format!("/api/v1/incidents/{}", inc["id"]));
    assert!(i["alerts"].as_array().unwrap().is_empty(), "{i}");

    // A refused policy change leaves nothing half-applied.
    let (s, _) = c.call(
        "PUT",
        "/api/v1/system/policy",
        Some(json!({"required_role": {"observe": "admin"}, "min_agent_version": "x"})),
    );
    assert_eq!(s, 400);
    assert_eq!(
        c.get("/api/v1/system/policy").1["required_role"]["observe"],
        "operator"
    );
}
