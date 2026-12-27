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
