//! 4.0 behaviour over real HTTP: the audit log's hash chain (FR-61).

use super::tests_e2e::*;
use super::tests_v3::{sql, user};
use serde_json::json;

#[test]
fn the_audit_chain_is_verified_over_the_api() {
    let srv = start();
    let mut c = admin(&srv);
    c.post("/api/v1/servers", json!({"name": "web-1"}));
    let (s, v) = c.get("/api/v1/audit/verify");
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["intact"], true, "{v}");
    assert!(v["records"].as_i64().unwrap() >= 2, "{v}");
    let (_, mut op) = user(&srv, &mut c, "op", "operator");
    assert_eq!(op.get("/api/v1/audit/verify").0, 403);
    let anchor = v["anchor"].as_str().unwrap().to_string();
    let (_, v) = c.get(&format!("/api/v1/audit/verify?anchor={anchor}"));
    assert_eq!(v["anchor_matches"], true, "{v}");
    assert_eq!(v["anchor_status"], "matches", "{v}");
    assert!(v["verified_at"].is_string(), "{v}");
    // Each verification is itself recorded, after the records it verified.
    let (_, last) = c.get("/api/v1/audit?action=audit_verify&limit=1");
    assert_eq!(last["items"][0]["outcome"], "ok", "{last}");
    assert_eq!(last["items"][0]["actor"], "admin", "{last}");
    let zeros = "0".repeat(64);
    let (_, v) = c.get(&format!("/api/v1/audit/verify?anchor=1:{zeros}"));
    assert_eq!(
        (v["intact"].clone(), v["anchor_status"].clone()),
        (json!(false), json!("differs")),
        "{v}"
    );
    assert!(v["broken_at"].is_null(), "{v}");
    let (_, v) = c.get(&format!("/api/v1/audit/verify?anchor=999999:{zeros}"));
    assert_eq!(v["anchor_status"], "missing", "{v}");
    let (_, last) = c.get("/api/v1/audit?action=audit_verify&limit=1");
    assert_eq!(last["items"][0]["outcome"], "broken", "{last}");
    assert_eq!(c.get("/api/v1/audit/verify?anchor=1:abc").0, 400);
    // An edit made directly in the database is found.
    sql(&srv, "UPDATE audit SET actor = 'mallory' WHERE id = 2");
    let (_, v) = c.get("/api/v1/audit/verify");
    assert_eq!(
        (v["intact"].clone(), v["broken_at"].clone()),
        (json!(false), json!(2)),
        "{v}"
    );
}

/// Databases written by the released 1.0.0, 2.0.0 and 3.0.0 binaries (scripts/make-upgrade-fixture.sh) are
/// upgraded at start, keep their accounts, servers, agent keys and history, and get an intact audit chain.
#[test]
fn released_databases_upgrade() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut seen = 0;
    for v in ["1.0.0", "2.0.0", "3.0.0"] {
        let file = fixtures.join(format!("state-{v}.db"));
        if !file.exists() {
            panic!("missing {}", file.display());
        }
        seen += 1;
        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(&file, dir.path().join("state.db")).unwrap();
        let srv = start_in(dir);
        let mut c = Client::new(&srv.base);
        let (s, v_) = c.post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": "fixture password 1"}),
        );
        assert_eq!(s, 200, "{v}: {v_}");
        let (_, servers) = c.get("/api/v1/servers");
        let web = &servers["items"][0];
        assert_eq!(web["name"], "web-1", "{v}: {servers}");
        assert_eq!(web["labels"]["env"], "prod", "{v}");
        // Enrolled and seen once (its key carried over); long since quiet.
        assert!(
            ["offline", "stale", "online"].contains(&web["agent"]["status"].as_str().unwrap_or("")),
            "{v}: {web}"
        );
        let (_, ex) = c.get("/api/v1/executions");
        let first = &ex["items"][0];
        assert_eq!(
            (first["action"].as_str(), first["status"].as_str()),
            (Some("system.info"), Some("succeeded")),
            "{v}: {ex}"
        );
        let (_, chk) = c.get("/api/v1/checks");
        assert_eq!(chk["items"][0]["name"], "self", "{v}");
        let (_, a) = c.get("/api/v1/audit/verify");
        assert_eq!(a["intact"], true, "{v}: {a}");
        assert!(a["records"].as_i64().unwrap() > 8, "{v}: {a}");
        let version: i64 = srv
            .state
            .db()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, crate::store::MIGRATIONS.len() as i64, "{v}");
    }
    assert_eq!(seen, 3);
}

/// The post-4.0 security review (docs/threat-model.md, "Security review (4.1)"): each finding stays fixed.
#[test]
fn post_4_0_review_findings_stay_fixed() {
    let srv = start();
    let mut c = admin(&srv);
    let (app, _a) = enrolled(&srv, &mut c, "app-1");
    let (db1, _b) = enrolled(&srv, &mut c, "db-1");
    let (_, ga) = c.post("/api/v1/groups", json!({"name": "apps"}));
    let (_, gb) = c.post("/api/v1/groups", json!({"name": "dbs"}));
    for (s, g) in [(app, &ga), (db1, &gb)] {
        let path = format!("/api/v1/servers/{s}");
        assert_eq!(
            c.call("PATCH", &path, Some(json!({"group_id": g["id"]}))).0,
            200
        );
    }
    let (_, mut op) = user(&srv, &mut c, "op", "operator");
    let (uid, mut scoped) = user(&srv, &mut c, "scoped", "operator");
    let path = format!("/api/v1/users/{uid}");
    assert_eq!(
        c.call("PATCH", &path, Some(json!({"groups": [ga["id"]]})))
            .0,
        200
    );

    // H2: the check an automation's rule watches is guarded like the rule itself.
    let (s, check) = c.post(
        "/api/v1/checks",
        json!({"name": "site", "kind": "tcp", "target": "127.0.0.1:9", "interval_secs": 60, "timeout_secs": 5}),
    );
    assert_eq!(s, 201, "{check}");
    let cid = check["id"].as_i64().unwrap();
    let (_, plain) = c.post(
        "/api/v1/checks",
        json!({"name": "other", "kind": "tcp", "target": "127.0.0.1:9", "interval_secs": 60, "timeout_secs": 5}),
    );
    let (s, rule) = c.post(
        "/api/v1/alert-rules",
        json!({"name": "site-down", "kind": "check", "check_id": cid, "severity": "major"}),
    );
    assert_eq!(s, 201, "{rule}");
    let (_, p) = c.post(
        "/api/v1/procedures",
        json!({"name": "status", "steps": [{"name": "s", "server": "app-1", "action": "service.status", "params": {"unit": "app.service"}}]}),
    );
    let (s, au) = c.post(
        "/api/v1/automations",
        json!({"name": "heal", "procedure_id": p["id"], "trigger": "alert", "alert_rule_id": rule["id"], "allowed_classes": ["observe"]}),
    );
    assert_eq!(s, 201, "{au}");
    let check_path = format!("/api/v1/checks/{cid}");
    for body in [json!({"target": "127.0.0.1:1"}), json!({"enabled": false})] {
        assert_eq!(op.call("PATCH", &check_path, Some(body)).0, 403);
    }
    assert_eq!(
        op.call("DELETE", &check_path, Some(json!({"confirm": "site"})))
            .0,
        403
    );
    assert_eq!(c.get(&format!("/api/v1/automations/{}", au["id"])).0, 200);
    // Checks no automation depends on stay operator business; admins may still change guarded ones.
    let other_path = format!("/api/v1/checks/{}", plain["id"]);
    assert_eq!(
        op.call("PATCH", &other_path, Some(json!({"interval_secs": 120})))
            .0,
        200
    );
    assert_eq!(
        c.call("PATCH", &check_path, Some(json!({"interval_secs": 120})))
            .0,
        200
    );

    // M1: an incident's timeline shows a limited user only the executions of their servers.
    let (_, inc) = c.post(
        "/api/v1/incidents",
        json!({"title": "slow", "severity": "minor"}),
    );
    let inc_id = inc["id"].as_i64().unwrap();
    for s in [app, db1] {
        let (st, v) = c.post(
            "/api/v1/executions",
            json!({"server_id": s, "action": "service.status", "params": {"unit": "app.service"}, "incident_id": inc_id}),
        );
        assert_eq!(st, 201, "{v}");
    }
    let timeline = |cl: &mut Client| -> String {
        cl.get(&format!("/api/v1/incidents/{inc_id}")).1["timeline"].to_string()
    };
    let full = timeline(&mut c);
    assert!(
        full.contains("on app-1") && full.contains("on db-1"),
        "{full}"
    );
    let limited = timeline(&mut scoped);
    assert!(
        limited.contains("on app-1") && !limited.contains("db-1"),
        "{limited}"
    );

    // L1: a limited user binds, changes and removes resources (and their edges) only on their servers.
    let res = |name: &str, server: i64| json!({"name": name, "kind": "application", "server_id": server, "unit": "app.service"});
    assert_eq!(scoped.post("/api/v1/resources", res("x", db1)).0, 404);
    let (s, mine) = scoped.post("/api/v1/resources", res("mine", app));
    assert_eq!(s, 201, "{mine}");
    let (_, theirs) = c.post("/api/v1/resources", res("theirs", db1));
    let theirs_path = format!("/api/v1/resources/{}", theirs["id"]);
    assert_eq!(
        scoped.call("PUT", &theirs_path, Some(res("theirs", app))).0,
        404
    );
    assert_eq!(scoped.call("DELETE", &theirs_path, None).0, 404);
    let mine_path = format!("/api/v1/resources/{}", mine["id"]);
    assert_eq!(
        scoped.call("PUT", &mine_path, Some(res("mine", db1))).0,
        404
    );
    let edge = json!({"resource_id": mine["id"], "depends_on": theirs["id"]});
    assert_eq!(scoped.post("/api/v1/dependencies", edge.clone()).0, 404);
    assert_eq!(c.post("/api/v1/dependencies", edge.clone()).0, 201);
    assert_eq!(
        scoped.call("DELETE", "/api/v1/dependencies", Some(edge)).0,
        404
    );

    // L2: a password change or reset ends the user's API tokens, not only their sessions.
    let (s, t) = op.post(
        "/api/v1/tokens",
        json!({"name": "cli", "expires_in_days": 30}),
    );
    assert_eq!(s, 201, "{t}");
    let mut bearer = Client::new(&srv.base);
    bearer.bearer = Some(t["token"].as_str().unwrap().into());
    assert_eq!(bearer.get("/api/v1/servers").0, 200);
    let (s, _) = op.post(
        "/api/v1/auth/password",
        json!({"current_password": "a new password 2", "new_password": "a third password 3"}),
    );
    assert_eq!(s, 204);
    assert_eq!(bearer.get("/api/v1/servers").0, 401);
    let (_, t) = op.post(
        "/api/v1/tokens",
        json!({"name": "cli", "expires_in_days": 30}),
    );
    bearer.bearer = Some(t["token"].as_str().unwrap().into());
    assert_eq!(bearer.get("/api/v1/servers").0, 200);
    let opid = c.get("/api/v1/users").1["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "op")
        .unwrap()["id"]
        .clone();
    let (s, _) = c.post(
        &format!("/api/v1/users/{opid}/password"),
        json!({"password": "reset password 4"}),
    );
    assert_eq!(s, 204);
    assert_eq!(bearer.get("/api/v1/servers").0, 401);
}
