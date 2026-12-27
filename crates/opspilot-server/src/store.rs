//! The control plane's state database (SQLite, WAL; ADR-003). The schema version is `PRAGMA user_version`;
//! [`MIGRATIONS`] upgrade an older database in order, each in one transaction, at start.

use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// Migration *n* (1-based) takes a database from version n-1 to n. Never edit a released migration; append one.
pub const MIGRATIONS: &[&str] = &[
    // 1 — v1.0: accounts, inventory, agents, metrics, checks, executions, audit.
    r#"
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    disabled INTEGER NOT NULL DEFAULT 0,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER,
    created_at INTEGER NOT NULL,
    password_changed_at INTEGER NOT NULL
);
CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ip TEXT,
    user_agent TEXT
);
CREATE TABLE api_tokens (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE TABLE groups (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE servers (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    group_id INTEGER REFERENCES groups (id) ON DELETE SET NULL,
    labels TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    agent_id TEXT UNIQUE,
    agent_key BLOB,
    enrolled_at INTEGER,
    revoked_at INTEGER,
    last_seen INTEGER,
    hostname TEXT,
    os TEXT,
    kernel TEXT,
    arch TEXT,
    agent_version TEXT,
    protocol INTEGER,
    capabilities TEXT,
    services TEXT,
    last_metrics TEXT
);
CREATE TABLE enrollment_tokens (
    token_hash BLOB PRIMARY KEY,
    server_id INTEGER NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);
CREATE TABLE metrics (
    server_id INTEGER NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    cpu REAL NOT NULL,
    mem_used INTEGER NOT NULL,
    mem_total INTEGER NOT NULL,
    swap_used INTEGER NOT NULL,
    swap_total INTEGER NOT NULL,
    load1 REAL NOT NULL,
    net_rx REAL NOT NULL,
    net_tx REAL NOT NULL,
    disk_used INTEGER NOT NULL,
    disk_total INTEGER NOT NULL,
    PRIMARY KEY (server_id, at)
) WITHOUT ROWID;
CREATE TABLE metrics_5m (
    server_id INTEGER NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    cpu REAL NOT NULL,
    cpu_max REAL NOT NULL,
    mem_used INTEGER NOT NULL,
    mem_total INTEGER NOT NULL,
    swap_used INTEGER NOT NULL,
    swap_total INTEGER NOT NULL,
    load1 REAL NOT NULL,
    net_rx REAL NOT NULL,
    net_tx REAL NOT NULL,
    disk_used INTEGER NOT NULL,
    disk_total INTEGER NOT NULL,
    PRIMARY KEY (server_id, at)
) WITHOUT ROWID;
CREATE TABLE checks (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind TEXT NOT NULL CHECK (kind IN ('http', 'tcp')),
    target TEXT NOT NULL,
    expect_status INTEGER,
    body_contains TEXT,
    interval_secs INTEGER NOT NULL,
    timeout_secs INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    server_id INTEGER REFERENCES servers (id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('up', 'down', 'unknown')),
    status_since INTEGER,
    last_checked INTEGER,
    last_latency_ms INTEGER,
    last_error TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE check_results (
    check_id INTEGER NOT NULL REFERENCES checks (id) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    latency_ms INTEGER,
    status_code INTEGER,
    error TEXT
);
CREATE INDEX check_results_by_check ON check_results (check_id, at);
CREATE TABLE executions (
    id INTEGER PRIMARY KEY,
    job_id TEXT NOT NULL UNIQUE,
    server_id INTEGER REFERENCES servers (id) ON DELETE SET NULL,
    server_name TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    params TEXT NOT NULL,
    class TEXT NOT NULL,
    summary TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'dispatched', 'succeeded', 'failed', 'rejected', 'timed_out',
        'lost', 'cancelled', 'expired')),
    requested_by TEXT NOT NULL,
    reason TEXT,
    decision TEXT NOT NULL,
    timeout_secs INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    dispatched_at INTEGER,
    deadline_at INTEGER,
    started_at INTEGER,
    finished_at INTEGER,
    exit_code INTEGER,
    stdout TEXT,
    stderr TEXT,
    data TEXT,
    error TEXT,
    truncated INTEGER NOT NULL DEFAULT 0,
    cancelled_by TEXT
);
CREATE INDEX executions_by_server ON executions (server_id, id);
CREATE INDEX executions_by_status ON executions (status);
CREATE INDEX executions_by_agent_status ON executions (agent_id, status, id);
CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    actor TEXT,
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL,
    ip TEXT,
    detail TEXT
);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"#,
];

pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let mut c = Connection::open(path)?;
    c.busy_timeout(std::time::Duration::from_secs(10))?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.pragma_update(None, "foreign_keys", "ON")?;
    c.pragma_update(None, "synchronous", "FULL")?;
    migrate(&mut c)?;
    Ok(c)
}

/// Applies the missing migrations; refuses a database newer than this build.
pub fn migrate(c: &mut Connection) -> rusqlite::Result<()> {
    let v: usize = c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
    if v > MIGRATIONS.len() {
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "state database version {v} is newer than this server ({}); use a newer opspilot-server",
            MIGRATIONS.len()
        )));
    }
    for (i, m) in MIGRATIONS.iter().enumerate().skip(v) {
        let tx = c.transaction()?;
        tx.execute_batch(m)?;
        tx.pragma_update(None, "user_version", (i + 1) as i64)?;
        tx.commit()?;
    }
    Ok(())
}

pub fn schema_version(c: &Connection) -> rusqlite::Result<i64> {
    c.query_row("PRAGMA user_version", [], |r| r.get(0))
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Days since 1970-01-01 → (year, month, day), proleptic Gregorian (H. Hinnant's algorithm).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// RFC 3339 UTC of a Unix time.
pub fn iso(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

pub fn iso_opt(t: Option<i64>) -> Option<String> {
    t.map(iso)
}

pub fn meta(c: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    c.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
        .optional()
}

pub fn set_meta(c: &Connection, key: &str, value: Option<&str>) -> rusqlite::Result<()> {
    match value {
        Some(v) => c.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, v],
        )?,
        None => c.execute("DELETE FROM meta WHERE key = ?1", [key])?,
    };
    Ok(())
}

/// One audit record. `detail` must never contain a secret.
pub struct Audit<'a> {
    pub actor: Option<&'a str>,
    pub action: &'a str,
    pub target: Option<String>,
    pub outcome: &'a str,
    pub ip: Option<&'a str>,
    pub detail: Option<String>,
}

pub fn audit(c: &Connection, a: Audit) {
    // An audit failure must not hide the action's own result; it is reported on stderr instead.
    if let Err(e) = c.execute(
        "INSERT INTO audit (at, actor, action, target, outcome, ip, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![now(), a.actor, a.action, a.target, a.outcome, a.ip, a.detail],
    ) {
        eprintln!("opspilot-server: cannot write audit record {}: {e}", a.action);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_and_time() {
        let dir = tempfile::tempdir().unwrap();
        let c = open(&dir.path().join("s.db")).unwrap();
        assert_eq!(schema_version(&c).unwrap(), MIGRATIONS.len() as i64);
        drop(c);
        let c = open(&dir.path().join("s.db")).unwrap();
        set_meta(&c, "k", Some("v")).unwrap();
        assert_eq!(meta(&c, "k").unwrap().as_deref(), Some("v"));
        set_meta(&c, "k", None).unwrap();
        assert_eq!(meta(&c, "k").unwrap(), None);
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_798_243_200 + 3661), "2026-12-26T01:01:01Z");
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    #[test]
    fn newer_databases_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        open(&path).unwrap();
        Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", 999)
            .unwrap();
        assert!(open(&path).unwrap_err().to_string().contains("newer"));
    }
}
