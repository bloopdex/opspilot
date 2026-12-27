//! Control-plane execution controls: the emergency stop, the class → role policy and the class → approval policy
//! (FR-31, FR-33, FR-34). Both live in the
//! `meta` table so they survive restarts and are changed only through audited admin endpoints.

use crate::api::Role;
use crate::store;
use opspilot_core::actions::Class;
use rusqlite::Connection;

const STOP_KEY: &str = "emergency_stop";

/// The stop record ("<actor> at <iso>: <reason>") while execution is halted.
pub fn emergency_stop(db: &Connection) -> rusqlite::Result<Option<String>> {
    store::meta(db, STOP_KEY)
}

pub fn set_emergency_stop(db: &Connection, record: Option<&str>) -> rusqlite::Result<()> {
    store::set_meta(db, STOP_KEY, record)
}

fn key(c: Class) -> String {
    format!("policy.role.{}", c.as_str())
}

/// The defaults: running anything on a host needs operator; disruptive actions need admin.
pub fn default_role(c: Class) -> Role {
    match c {
        Class::Observe | Class::Operate => Role::Operator,
        Class::Disruptive => Role::Admin,
    }
}

/// The minimum role for a class. Never below operator: viewers can never execute.
pub fn required_role(db: &Connection, c: Class) -> rusqlite::Result<Role> {
    Ok(store::meta(db, &key(c))?
        .and_then(|r| Role::parse(&r))
        .filter(|r| *r >= Role::Operator)
        .unwrap_or_else(|| default_role(c)))
}

pub fn set_required_role(db: &Connection, c: Class, r: Role) -> Result<(), String> {
    if r < Role::Operator {
        return Err("viewers can never execute actions; the minimum is operator".into());
    }
    store::set_meta(db, &key(c), Some(r.as_str())).map_err(|e| e.to_string())
}

/// Whether actions of this class need a second person's approval (off by default).
pub fn approval_required(db: &Connection, c: Class) -> rusqlite::Result<bool> {
    Ok(store::meta(db, &format!("policy.approval.{}", c.as_str()))?.as_deref() == Some("1"))
}

pub fn set_approval_required(db: &Connection, c: Class, on: bool) -> rusqlite::Result<()> {
    store::set_meta(
        db,
        &format!("policy.approval.{}", c.as_str()),
        on.then_some("1"),
    )
}

pub const MIN_AGENT_KEY: &str = "policy.min_agent_version";

/// `major.minor.patch` as numbers; anything else (a pre-release suffix included) is not a version we compare.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut p = v.split('.').map(|n| n.parse::<u64>().ok());
    let r = (p.next()??, p.next()??, p.next()??);
    p.next().is_none().then_some(r)
}

/// Whether an agent reporting `version` is older than the minimum. Unknown versions are flagged too: an agent that
/// does not say what it is cannot be shown to meet the minimum.
pub fn outdated(version: Option<&str>, min: Option<&str>) -> bool {
    match min.and_then(parse_version) {
        None => false,
        Some(m) => version.and_then(parse_version).is_none_or(|v| v < m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_versions_compare_numerically() {
        assert!(!outdated(Some("1.2.3"), None));
        assert!(outdated(Some("1.9.0"), Some("1.10.0")));
        assert!(!outdated(Some("1.10.0"), Some("1.10.0")));
        assert!(!outdated(Some("2.0.0"), Some("1.10.0")));
        assert!(outdated(None, Some("1.0.0")));
        assert!(outdated(Some("garbage"), Some("1.0.0")));
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
    }

    #[test]
    fn roles_never_drop_below_operator() {
        let dir = tempfile::tempdir().unwrap();
        let db = store::open(&dir.path().join("s.db")).unwrap();
        assert_eq!(required_role(&db, Class::Disruptive).unwrap(), Role::Admin);
        assert!(set_required_role(&db, Class::Observe, Role::Viewer).is_err());
        set_required_role(&db, Class::Disruptive, Role::Operator).unwrap();
        assert_eq!(
            required_role(&db, Class::Disruptive).unwrap(),
            Role::Operator
        );
        store::set_meta(&db, "policy.role.observe", Some("viewer")).unwrap();
        assert_eq!(
            required_role(&db, Class::Observe).unwrap(),
            Role::Operator,
            "a tampered value is ignored"
        );
        assert!(emergency_stop(&db).unwrap().is_none());
        set_emergency_stop(&db, Some("x")).unwrap();
        assert_eq!(emergency_stop(&db).unwrap().as_deref(), Some("x"));
    }
}
