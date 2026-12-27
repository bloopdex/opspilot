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
    // 2 — v2.0: procedures and runs, approvals, automations, alert rules and alerts, incidents, resources and
    // dependencies. Executions gain the run and the incident they belong to.
    r#"
CREATE TABLE procedures (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL,
    requires_approval INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE procedure_versions (
    procedure_id INTEGER NOT NULL REFERENCES procedures (id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    steps TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (procedure_id, version)
);
CREATE TABLE incidents (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('minor', 'major', 'critical')),
    status TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'resolved')),
    summary TEXT NOT NULL DEFAULT '',
    opened_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    acknowledged_at INTEGER,
    acknowledged_by TEXT,
    resolved_at INTEGER,
    resolved_by TEXT
);
CREATE INDEX incidents_by_status ON incidents (status, id);
CREATE TABLE incident_events (
    id INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    actor TEXT,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    ref_id INTEGER
);
CREATE INDEX incident_events_by_incident ON incident_events (incident_id, id);
CREATE TABLE runs (
    id INTEGER PRIMARY KEY,
    procedure_id INTEGER REFERENCES procedures (id) ON DELETE SET NULL,
    procedure_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    steps TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending_approval', 'running', 'succeeded', 'failed', 'cancelled', 'rejected')),
    requested_by TEXT NOT NULL,
    trigger TEXT NOT NULL,
    reason TEXT,
    decision TEXT NOT NULL,
    incident_id INTEGER REFERENCES incidents (id) ON DELETE SET NULL,
    automation_id INTEGER,
    step INTEGER NOT NULL DEFAULT 0,
    attempt INTEGER NOT NULL DEFAULT 0,
    execution_id INTEGER,
    step_started_at INTEGER,
    next_at INTEGER,
    any_failed INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    started_at INTEGER,
    finished_at INTEGER,
    cancelled_by TEXT,
    classes TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX runs_by_status ON runs (status, id);
CREATE INDEX runs_by_automation ON runs (automation_id, created_at);
CREATE TABLE run_events (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    step INTEGER,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    execution_id INTEGER
);
CREATE INDEX run_events_by_run ON run_events (run_id, id);
CREATE TABLE approvals (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('execution', 'run')),
    run_id INTEGER REFERENCES runs (id) ON DELETE CASCADE,
    request TEXT,
    class TEXT NOT NULL,
    summary TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    required_role TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    decided_by TEXT,
    decided_at INTEGER,
    note TEXT,
    execution_id INTEGER
);
CREATE INDEX approvals_by_status ON approvals (status, id);
CREATE TABLE alert_rules (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind TEXT NOT NULL CHECK (kind IN ('metric', 'check', 'agent_offline')),
    server_id INTEGER REFERENCES servers (id) ON DELETE CASCADE,
    metric TEXT CHECK (metric IN ('cpu', 'memory', 'disk', 'swap', 'load1')),
    op TEXT CHECK (op IN ('>', '<')),
    threshold REAL,
    for_secs INTEGER NOT NULL DEFAULT 0,
    check_id INTEGER REFERENCES checks (id) ON DELETE CASCADE,
    severity TEXT NOT NULL CHECK (severity IN ('minor', 'major', 'critical')),
    open_incident INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY,
    rule_id INTEGER NOT NULL REFERENCES alert_rules (id) ON DELETE CASCADE,
    rule_name TEXT NOT NULL,
    subject TEXT NOT NULL,
    server_id INTEGER REFERENCES servers (id) ON DELETE SET NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('firing', 'resolved')),
    message TEXT NOT NULL,
    value REAL,
    started_at INTEGER NOT NULL,
    resolved_at INTEGER,
    incident_id INTEGER REFERENCES incidents (id) ON DELETE SET NULL
);
CREATE UNIQUE INDEX alerts_one_firing ON alerts (rule_id, subject) WHERE status = 'firing';
CREATE INDEX alerts_by_id ON alerts (status, id);
CREATE TABLE automations (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    procedure_id INTEGER NOT NULL REFERENCES procedures (id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    trigger TEXT NOT NULL CHECK (trigger IN ('schedule', 'alert')),
    interval_minutes INTEGER,
    alert_rule_id INTEGER REFERENCES alert_rules (id) ON DELETE CASCADE,
    allowed_classes TEXT NOT NULL,
    max_runs_per_hour INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    next_run_at INTEGER,
    last_run_at INTEGER,
    last_result TEXT,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE resources (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind TEXT NOT NULL CHECK (kind IN ('application', 'database', 'cache', 'worker', 'external', 'service')),
    server_id INTEGER REFERENCES servers (id) ON DELETE SET NULL,
    unit TEXT,
    description TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE dependencies (
    resource_id INTEGER NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    depends_on INTEGER NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    source TEXT NOT NULL DEFAULT 'configured' CHECK (source IN ('configured', 'observed', 'inferred')),
    note TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    PRIMARY KEY (resource_id, depends_on),
    CHECK (resource_id <> depends_on)
);
CREATE INDEX dependencies_by_target ON dependencies (depends_on);
CREATE TABLE incident_resources (
    incident_id INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    resource_id INTEGER NOT NULL REFERENCES resources (id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, resource_id)
);
ALTER TABLE executions ADD COLUMN run_id INTEGER REFERENCES runs (id) ON DELETE SET NULL;
ALTER TABLE executions ADD COLUMN incident_id INTEGER REFERENCES incidents (id) ON DELETE SET NULL;
"#,
    // 3: notifications, maintenance windows, group scopes, key rotation, certificate expiry, automation schedules.
    r#"
CREATE TABLE channels (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    kind TEXT NOT NULL CHECK (kind IN ('webhook', 'slack', 'discord', 'ntfy')),
    url_sealed BLOB NOT NULL,
    url_hint TEXT NOT NULL,
    min_severity TEXT NOT NULL DEFAULT 'minor' CHECK (min_severity IN ('minor', 'major', 'critical')),
    enabled INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE rule_channels (
    rule_id INTEGER NOT NULL REFERENCES alert_rules (id) ON DELETE CASCADE,
    channel_id INTEGER NOT NULL REFERENCES channels (id) ON DELETE CASCADE,
    PRIMARY KEY (rule_id, channel_id)
);
CREATE TABLE notifications (
    id INTEGER PRIMARY KEY,
    channel_id INTEGER NOT NULL REFERENCES channels (id) ON DELETE CASCADE,
    alert_id INTEGER REFERENCES alerts (id) ON DELETE SET NULL,
    event TEXT NOT NULL CHECK (event IN ('firing', 'resolved', 'test')),
    payload TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL,
    last_error TEXT,
    created_at INTEGER NOT NULL,
    sent_at INTEGER
);
CREATE INDEX notifications_due ON notifications (status, next_at);
CREATE TABLE maintenance (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    server_id INTEGER REFERENCES servers (id) ON DELETE CASCADE,
    group_id INTEGER REFERENCES groups (id) ON DELETE CASCADE,
    starts_at INTEGER NOT NULL,
    ends_at INTEGER NOT NULL,
    block_automation INTEGER NOT NULL DEFAULT 1,
    reason TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    CHECK (ends_at > starts_at),
    CHECK (server_id IS NULL OR group_id IS NULL)
);
CREATE INDEX maintenance_by_end ON maintenance (ends_at);
CREATE TABLE user_groups (
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    group_id INTEGER NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);
-- A scoped user sees and acts on the servers of its groups only; with no group left, on none.
ALTER TABLE users ADD COLUMN scoped INTEGER NOT NULL DEFAULT 0;
ALTER TABLE checks ADD COLUMN cert_warn_days INTEGER;
ALTER TABLE checks ADD COLUMN cert_expires_at INTEGER;
ALTER TABLE servers ADD COLUMN rotate_requested_at INTEGER;
ALTER TABLE servers ADD COLUMN key_rotated_at INTEGER;
ALTER TABLE automations ADD COLUMN daily_at TEXT;
ALTER TABLE automations ADD COLUMN cooldown_minutes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE automations ADD COLUMN cooldown_until INTEGER;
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

/// One entry on an incident's timeline. Like the audit log, a failure is reported, not propagated.
pub fn incident_event(
    c: &Connection,
    incident: i64,
    actor: Option<&str>,
    kind: &str,
    message: &str,
    ref_id: Option<i64>,
) {
    if let Err(e) = c.execute(
        "INSERT INTO incident_events (incident_id, at, actor, kind, message, ref_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![incident, now(), actor, kind, message, ref_id],
    ) {
        eprintln!("opspilot-server: cannot write incident #{incident} event: {e}");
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

    /// A 1.0 database (schema 1) with data upgrades in place; nothing is lost.
    #[test]
    fn a_version_1_database_upgrades() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        {
            let mut c = Connection::open(&path).unwrap();
            let tx = c.transaction().unwrap();
            tx.execute_batch(MIGRATIONS[0]).unwrap();
            tx.pragma_update(None, "user_version", 1).unwrap();
            tx.commit().unwrap();
            c.execute(
                "INSERT INTO servers (name, created_at, updated_at) VALUES ('web-1', 1, 1)",
                [],
            )
            .unwrap();
            c.execute(
                "INSERT INTO executions (job_id, server_id, server_name, agent_id, action, params, class, summary, status,
                     requested_by, decision, timeout_secs, created_at, expires_at)
                 VALUES ('job_1', 1, 'web-1', 'a', 'service.status', '{}', 'observe', 's', 'succeeded', 'admin', 'allowed', 30, 1, 2)",
                [],
            )
            .unwrap();
        }
        let c = open(&path).unwrap();
        assert_eq!(schema_version(&c).unwrap(), MIGRATIONS.len() as i64);
        let (name, run): (String, Option<i64>) = c
            .query_row(
                "SELECT server_name, run_id FROM executions WHERE job_id = 'job_1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((name.as_str(), run), ("web-1", None));
    }

    /// 2.0 → 3.0: existing users stay unlimited, checks keep working without a certificate warning.
    #[test]
    fn a_version_2_database_upgrades() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        {
            let mut c = Connection::open(&path).unwrap();
            let tx = c.transaction().unwrap();
            tx.execute_batch(MIGRATIONS[0]).unwrap();
            tx.execute_batch(MIGRATIONS[1]).unwrap();
            tx.pragma_update(None, "user_version", 2).unwrap();
            tx.commit().unwrap();
            c.execute_batch(
                "INSERT INTO users (username, password_hash, role, created_at, password_changed_at) VALUES ('op', 'x', 'operator', 1, 1);
                 INSERT INTO checks (name, kind, target, interval_secs, timeout_secs, created_at) VALUES ('web', 'tcp', 'a:1', 30, 5, 1);",
            )
            .unwrap();
        }
        let c = open(&path).unwrap();
        assert_eq!(schema_version(&c).unwrap(), MIGRATIONS.len() as i64);
        let scoped: bool = c
            .query_row("SELECT scoped FROM users", [], |r| r.get(0))
            .unwrap();
        let warn: Option<i64> = c
            .query_row("SELECT cert_warn_days FROM checks", [], |r| r.get(0))
            .unwrap();
        assert_eq!((scoped, warn), (false, None));
        let tables: i64 = c
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name IN ('channels', 'notifications', 'maintenance', 'user_groups')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tables, 4);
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
