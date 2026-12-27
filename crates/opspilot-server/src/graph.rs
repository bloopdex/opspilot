//! The resource dependency graph (FR-51, FR-52): which resources an action on a server may affect, and why.
//! A resource runs on a server (optionally as a named unit); an edge says one resource depends on another. Impact
//! follows edges from the resources an action touches to everything that depends on them, transitively.

use rusqlite::{Connection, params};
use serde_json::{Value as J, json};
use std::collections::{BTreeMap, VecDeque};

/// The resources an action on `server_id` may affect. `unit` narrows a service action to the resources implemented
/// by that unit (plus those on the server with no unit recorded, which may be affected). Each item says why.
pub fn impact(db: &Connection, server_id: i64, unit: Option<&str>) -> rusqlite::Result<Vec<J>> {
    let mut st = db.prepare_cached(
        "SELECT r.id, r.name, r.kind, r.unit, s.name FROM resources r JOIN servers s ON s.id = r.server_id
         WHERE r.server_id = ?1 ORDER BY r.name",
    )?;
    let direct: Vec<(i64, String, String, Option<String>, String)> = st
        .query_map([server_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    // id → (name, kind, why, depth)
    let mut found: BTreeMap<i64, (String, String, String, u32)> = BTreeMap::new();
    let mut queue = VecDeque::new();
    for (id, name, kind, runs_as, server) in direct {
        let why = match (unit, runs_as.as_deref()) {
            (Some(u), Some(r)) if u == r => format!("runs on {server} as {r}"),
            (Some(_), Some(_)) => continue,
            (Some(_), None) => {
                format!("runs on {server} (no unit recorded, so it may be affected)")
            }
            (None, _) => format!("runs on {server}"),
        };
        found.insert(id, (name, kind, why, 0));
        queue.push_back(id);
    }
    let mut dependents = db.prepare_cached(
        "SELECT r.id, r.name, r.kind, d.source FROM dependencies d JOIN resources r ON r.id = d.resource_id
         WHERE d.depends_on = ?1 ORDER BY r.name",
    )?;
    while let Some(id) = queue.pop_front() {
        let (via, depth) = {
            let f = &found[&id];
            (f.0.clone(), f.3)
        };
        let rows: Vec<(i64, String, String, String)> = dependents
            .query_map(params![id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        for (rid, name, kind, source) in rows {
            if found.contains_key(&rid) {
                continue;
            }
            found.insert(
                rid,
                (
                    name,
                    kind,
                    format!("depends on {via} ({source})"),
                    depth + 1,
                ),
            );
            queue.push_back(rid);
        }
    }
    let mut items: Vec<_> = found.into_iter().collect();
    items.sort_by(|a, b| (a.1.3, &a.1.0).cmp(&(b.1.3, &b.1.0)));
    Ok(items
        .into_iter()
        .map(|(id, (name, kind, why, depth))| {
            json!({"id": id, "name": name, "kind": kind, "why": why, "direct": depth == 0})
        })
        .collect())
}

/// The unit a request targets, when it targets one (service actions).
pub fn unit_of<'a>(action: &str, params: &'a serde_json::Map<String, J>) -> Option<&'a str> {
    action
        .starts_with("service.")
        .then(|| params.get("unit").and_then(J::as_str))
        .flatten()
}

/// One line for a decision record: "may affect: api (runs on web-1 as api.service), shop (depends on api …)".
pub fn summary(items: &[J]) -> Option<String> {
    (!items.is_empty()).then(|| {
        let names: Vec<String> = items
            .iter()
            .take(10)
            .map(|i| {
                format!(
                    "{} ({})",
                    i["name"].as_str().unwrap_or(""),
                    i["why"].as_str().unwrap_or("")
                )
            })
            .collect();
        let more = items.len().saturating_sub(10);
        format!(
            "may affect: {}{}",
            names.join(", "),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        )
    })
}

/// Whether adding the edge `resource → depends_on` would close a cycle.
pub fn creates_cycle(db: &Connection, resource: i64, depends_on: i64) -> rusqlite::Result<bool> {
    // A cycle exists if `resource` is reachable from `depends_on` by following "depends on" edges.
    let mut st = db.prepare_cached("SELECT depends_on FROM dependencies WHERE resource_id = ?1")?;
    let mut seen = std::collections::HashSet::new();
    let mut queue = VecDeque::from([depends_on]);
    while let Some(id) = queue.pop_front() {
        if id == resource {
            return Ok(true);
        }
        if seen.insert(id) {
            for next in st.query_map([id], |r| r.get::<_, i64>(0))? {
                queue.push_back(next?);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impact_follows_dependencies_and_units() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::store::open(&dir.path().join("s.db")).unwrap();
        db.execute_batch(
            "INSERT INTO servers (id, name, created_at, updated_at) VALUES (1, 'db-1', 0, 0), (2, 'web-1', 0, 0);
             INSERT INTO resources (id, name, kind, server_id, unit, created_at, updated_at) VALUES
               (1, 'postgres', 'database', 1, 'postgresql.service', 0, 0),
               (2, 'redis', 'cache', 1, 'redis.service', 0, 0),
               (3, 'api', 'application', 2, 'api.service', 0, 0),
               (4, 'shop', 'external', NULL, NULL, 0, 0),
               (5, 'backup-agent', 'worker', 1, NULL, 0, 0);
             INSERT INTO dependencies (resource_id, depends_on, created_at) VALUES (3, 1, 0), (4, 3, 0), (3, 2, 0);",
        )
        .unwrap();
        let names = |v: Vec<J>| {
            v.iter()
                .map(|i| i["name"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        let pg = impact(&db, 1, Some("postgresql.service")).unwrap();
        assert_eq!(
            names(pg.clone()),
            ["backup-agent", "postgres", "api", "shop"]
        );
        assert_eq!(pg[2]["why"], "depends on postgres (configured)");
        assert_eq!(pg[3]["why"], "depends on api (configured)");
        // A reboot of db-1 affects everything on it, and api once (not twice through two paths).
        assert_eq!(
            names(impact(&db, 1, None).unwrap()),
            ["backup-agent", "postgres", "redis", "api", "shop"]
        );
        assert!(impact(&db, 2, Some("other.service")).unwrap().is_empty());
        assert!(
            creates_cycle(&db, 1, 4).unwrap(),
            "postgres → shop would close shop → api → postgres"
        );
        assert!(!creates_cycle(&db, 4, 2).unwrap());
        assert!(summary(&[]).is_none());
    }
}
