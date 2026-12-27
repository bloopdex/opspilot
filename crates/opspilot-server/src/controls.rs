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

#[cfg(test)]
mod tests {
    use super::*;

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
