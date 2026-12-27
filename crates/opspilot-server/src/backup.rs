//! `opspilot-server backup` and `restore` (4.0): a consistent copy of the state database (taken while the server
//! runs) with the signing key and the secrets key, and a manifest of SHA-256 sums. A restore copies the backup into a
//! staging directory and checks the copy completely before it swaps anything; what it replaces is moved to
//! `pre-restore-<time>` in the data directory, never deleted. The manifest is not signed: a restore trusts the backup
//! as much as the place it was kept.

use crate::{crypto, store};
use opspilot_core::sign::sha256_hex;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value as J, json};
use std::fs::File;
use std::path::{Path, PathBuf};

const FORMAT: i64 = 1;
const DB: &str = "state.db";
const KEYS: [(&str, bool); 2] = [("signing.key", true), ("secrets.key", false)];
/// Everything a restore replaces, in the order it is moved.
const STATE: [&str; 5] = [
    DB,
    "state.db-wal",
    "state.db-shm",
    "signing.key",
    "secrets.key",
];

/// Held by a running server for its whole life: one server per data directory, and no restore under it.
pub fn lock(data_dir: &Path) -> Result<File, String> {
    let path = data_dir.join("server.lock");
    let f = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err(format!(
            "{} is in use by a running opspilot-server; stop it first",
            data_dir.display()
        )),
        // A file system without locks: run as before 4.0, and say so.
        Err(std::fs::TryLockError::Error(e)) => {
            eprintln!(
                "opspilot-server: warning: cannot lock {} ({e}); make sure only one server uses this directory",
                path.display()
            );
            Ok(f)
        }
    }
}

/// Integrity, schema version, shape and audit chain of a database file, as the manifest records them.
fn inspect(path: &Path) -> Result<J, String> {
    let e = |e: rusqlite::Error| format!("{}: {e}", path.display());
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(e)?;
    c.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(e)?;
    c.pragma_update(None, "trusted_schema", false).map_err(e)?;
    let ok: String = c
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(e)?;
    if ok != "ok" {
        return Err(format!("{} is damaged: {ok}", path.display()));
    }
    // OpsPilot never creates triggers or views; one in a backup would run inside the server.
    let odd: Option<String> = c
        .query_row(
            "SELECT type || ' ' || name FROM sqlite_master WHERE type IN ('trigger', 'view') LIMIT 1",
            [],
            |r| r.get(0),
        )
        .ok();
    if let Some(what) = odd {
        return Err(format!(
            "{} contains a {what}, which OpsPilot never creates",
            path.display()
        ));
    }
    let schema = store::schema_version(&c).map_err(e)?;
    if schema > store::MIGRATIONS.len() as i64 {
        return Err(format!(
            "the backup is from a newer server (schema {schema}); use a newer opspilot-server"
        ));
    }
    // Databases before 4.0 have no chain; it is made when the restored database is opened.
    let audit = if schema >= 4 {
        let a = store::verify_audit(&c).map_err(e)?;
        let (broken_at, reason) = a.problem.unzip();
        json!({"records": a.records, "last_id": a.last_id, "head": a.head, "broken_at": broken_at, "reason": reason})
    } else {
        J::Null
    };
    Ok(json!({"schema_version": schema, "audit": audit}))
}

fn digest(path: &Path) -> Result<String, String> {
    std::fs::read(path)
        .map(|b| sha256_hex(&b))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn copy_private(from: &Path, to: &Path) -> Result<(), String> {
    let b = std::fs::read(from).map_err(|e| format!("cannot read {}: {e}", from.display()))?;
    crypto::write_private(to, &b).map_err(|e| format!("cannot write {}: {e}", to.display()))
}

/// Owner-only on Unix; an error when that cannot be set (the directory or file belongs to someone else).
fn private(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("cannot make {} private: {e}", path.display()))?;
    }
    let _ = (path, mode);
    Ok(())
}

/// `<dir>/<prefix>-<time>`, or with a counter: never one that exists.
fn fresh_dir(dir: &Path, prefix: &str) -> Result<PathBuf, String> {
    let t = store::now();
    for n in 0..1000 {
        let p = dir.join(match n {
            0 => format!("{prefix}-{t}"),
            _ => format!("{prefix}-{t}-{n}"),
        });
        match std::fs::create_dir(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create {}: {e}", p.display())),
        }
    }
    Err(format!(
        "cannot find a free {prefix} name in {}",
        dir.display()
    ))
}

/// Writes a backup into `out`, which must not exist or be empty. Safe while the server runs. A broken audit chain
/// does not stop it (a copy is most needed then): the manifest records where it breaks.
pub fn backup(data_dir: &Path, out: &Path) -> Result<String, String> {
    let src = data_dir.join(DB);
    // exists() is false on "permission denied" too, which would send the operator looking for a missing file.
    match src.try_exists() {
        Ok(true) => {}
        Ok(false) => return Err(format!("no {} in {}", DB, data_dir.display())),
        Err(e) => {
            return Err(format!(
                "cannot read {}: {e} (run as the user that owns the data directory)",
                src.display()
            ));
        }
    }
    if out.read_dir().is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} is not empty", out.display()));
    }
    std::fs::create_dir_all(out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    // 0700 on Unix; on Windows an owner-only ACL that the files written into it inherit.
    opspilot_core::restrict_dir(out)?;
    let written = |name: &str| out.join(name);
    let r = (|| {
        let db = written(DB);
        // VACUUM INTO is a consistent snapshot, including what is still in the WAL.
        Connection::open_with_flags(&src, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .and_then(|c| {
                c.busy_timeout(std::time::Duration::from_secs(10))?;
                c.execute("VACUUM INTO ?1", [db.to_string_lossy()])
            })
            .map_err(|e| format!("cannot copy the database: {e}"))?;
        private(&db, 0o600)?;
        let mut files = serde_json::Map::new();
        files.insert(DB.into(), digest(&db)?.into());
        for (name, required) in KEYS {
            let from = data_dir.join(name);
            if from.exists() {
                copy_private(&from, &written(name))?;
                files.insert(name.into(), digest(&written(name))?.into());
            } else if required {
                return Err(format!("no {name} in {}", data_dir.display()));
            }
        }
        let state = inspect(&db)?;
        let manifest = json!({
            "format": FORMAT,
            "created_at": store::iso(store::now()),
            "server_version": env!("CARGO_PKG_VERSION"),
            "schema_version": state["schema_version"],
            "audit": state["audit"],
            "files": files,
        });
        crypto::write_private(
            &written("manifest.json"),
            serde_json::to_string_pretty(&manifest)
                .unwrap_or_default()
                .as_bytes(),
        )
        .map_err(|e| format!("cannot write the manifest: {e}"))?;
        let a = &state["audit"];
        let warning = match a["broken_at"].as_i64() {
            Some(id) => format!(
                "\nwarning: the audit log is broken at record {id} ({}); the backup records it",
                a["reason"].as_str().unwrap_or("")
            ),
            None => String::new(),
        };
        Ok(format!(
            "backup written to {} ({} file(s), schema {}, audit last #{} head {}){warning}",
            out.display(),
            files.len(),
            state["schema_version"],
            a["last_id"],
            a["head"].as_str().unwrap_or("-"),
        ))
    })();
    if r.is_err() {
        // Leave no half backup that looks complete.
        for name in [DB, KEYS[0].0, KEYS[1].0, "manifest.json"] {
            let _ = std::fs::remove_file(written(name));
        }
    }
    r
}

/// Checks a backup completely, then puts it in place of the data directory's state. The server must be stopped. A
/// backup whose audit chain is broken is refused unless `accept_broken_audit`.
pub fn restore(data_dir: &Path, from: &Path, accept_broken_audit: bool) -> Result<String, String> {
    let m: J = std::fs::read(from.join("manifest.json"))
        .map_err(|e| format!("{}: no manifest.json ({e})", from.display()))
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| format!("manifest.json: {e}")))?;
    if m["format"] != FORMAT {
        return Err(format!("unknown backup format {}", m["format"]));
    }
    let files = m["files"]
        .as_object()
        .ok_or("manifest.json lists no files")?;
    for name in [DB, KEYS[0].0] {
        if !files.contains_key(name) {
            return Err(format!("the backup has no {name}"));
        }
    }
    if let Some(name) = files
        .keys()
        .find(|n| *n != DB && !KEYS.iter().any(|(k, _)| k == n))
    {
        return Err(format!("unexpected file {name} in the manifest"));
    }
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    let _lock = lock(data_dir)?;
    // Stage: copy, then check the copies themselves (what is checked is what is put in place).
    let staging = fresh_dir(data_dir, ".restore-staging")?;
    let checked = (|| {
        for (name, sum) in files {
            copy_private(&from.join(name), &staging.join(name))?;
            if digest(&staging.join(name))? != sum.as_str().unwrap_or_default() {
                return Err(format!(
                    "{name} does not match the manifest: the backup is damaged or was changed"
                ));
            }
        }
        let state = inspect(&staging.join(DB))?;
        if let Some(id) = state["audit"]["broken_at"].as_i64()
            && !accept_broken_audit
        {
            return Err(format!(
                "the backup's audit log is broken at record {id} ({}); restore it anyway with --accept-broken-audit",
                state["audit"]["reason"].as_str().unwrap_or("")
            ));
        }
        // Opening migrates an older backup to this version (and chains its audit log).
        let c =
            store::open(&staging.join(DB)).map_err(|e| format!("the backup's database: {e}"))?;
        let a = store::verify_audit(&c).map_err(|e| e.to_string())?;
        if let Some((id, why)) = a.problem
            && !accept_broken_audit
        {
            return Err(format!("the audit log is broken at record {id}: {why}"));
        }
        drop(c);
        Ok(state)
    })();
    let state = match checked {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    // Swap: move the current state aside, then the staged state in; on a failure, put everything back.
    let aside = fresh_dir(data_dir, "pre-restore")?;
    let mut moved = vec![];
    let mut placed = vec![];
    let swap = (|| {
        for name in STATE {
            let p = data_dir.join(name);
            if p.exists() {
                std::fs::rename(&p, aside.join(name))
                    .map_err(|e| format!("cannot move {} aside: {e}", p.display()))?;
                moved.push(name);
            }
        }
        for name in STATE {
            let p = staging.join(name);
            if p.exists() {
                std::fs::rename(&p, data_dir.join(name))
                    .map_err(|e| format!("cannot put {name} in place: {e}"))?;
                placed.push(name);
            }
        }
        Ok::<(), String>(())
    })();
    if let Err(e) = swap {
        for name in &placed {
            let _ = std::fs::remove_file(data_dir.join(name));
        }
        let back: Vec<_> = moved
            .iter()
            .filter(|n| std::fs::rename(aside.join(n), data_dir.join(n)).is_err())
            .collect();
        let _ = std::fs::remove_dir_all(&staging);
        return Err(if back.is_empty() {
            let _ = std::fs::remove_dir(&aside);
            format!("{e}; nothing was changed")
        } else {
            format!(
                "{e}; {} could not be put back: they are in {}",
                back.len(),
                aside.display()
            )
        });
    }
    let _ = std::fs::remove_dir_all(&staging);
    let kept = if moved.is_empty() {
        let _ = std::fs::remove_dir(&aside);
        String::new()
    } else {
        format!("; the previous files are in {}", aside.display())
    };
    Ok(format!(
        "restored a backup of {} (schema {} → {}){kept}",
        m["created_at"].as_str().unwrap_or("?"),
        state["schema_version"],
        store::MIGRATIONS.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(dir: &Path) {
        let c = store::open(&dir.join(DB)).unwrap();
        c.execute(
            "INSERT INTO users (username, password_hash, role, created_at, password_changed_at) VALUES ('admin', 'x', 'admin', 1, 1)",
            [],
        )
        .unwrap();
        for action in ["login", "logout"] {
            store::audit(
                &c,
                store::Audit {
                    actor: Some("admin"),
                    action,
                    target: None,
                    outcome: "ok",
                    ip: None,
                    detail: None,
                },
            );
        }
        crypto::load_signer(dir).unwrap();
        crypto::load_sealer(dir).unwrap();
    }

    fn sum(p: &Path) -> String {
        digest(p).unwrap()
    }

    /// Changes the backup's database, then fixes the manifest's sum so only deeper checks can notice.
    fn tamper(out: &Path, sql: &str) {
        Connection::open(out.join(DB))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
        let mut m: J =
            serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
        m["files"][DB] = sum(&out.join(DB)).into();
        std::fs::remove_file(out.join("manifest.json")).unwrap();
        std::fs::write(out.join("manifest.json"), m.to_string()).unwrap();
    }

    #[test]
    fn a_backup_restores_into_an_empty_or_used_directory() {
        let t = tempfile::tempdir().unwrap();
        let (live, out, other) = (
            t.path().join("live"),
            t.path().join("b"),
            t.path().join("other"),
        );
        std::fs::create_dir_all(&live).unwrap();
        data(&live);
        // The live server holds its lock; a backup is still possible.
        let held = lock(&live).unwrap();
        let msg = backup(&live, &out).unwrap();
        assert!(
            msg.contains("3 file(s)") && !msg.contains("warning"),
            "{msg}"
        );
        assert!(backup(&live, &out).unwrap_err().contains("not empty"));
        assert!(restore(&live, &out, false).unwrap_err().contains("running"));
        drop(held);
        // Into a fresh directory.
        let msg = restore(&other, &out, false).unwrap();
        assert!(!msg.contains("pre-restore"), "{msg}");
        let c = store::open(&other.join(DB)).unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM users", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            sum(&other.join("signing.key")),
            sum(&live.join("signing.key"))
        );
        drop(c);
        // Over a used directory, twice in the same second: each keeps what it replaced, in its own directory.
        assert!(restore(&live, &out, false).unwrap().contains("pre-restore"));
        assert!(restore(&live, &out, false).unwrap().contains("pre-restore"));
        let names: Vec<String> = std::fs::read_dir(&live)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let aside: Vec<_> = names
            .iter()
            .filter(|n| n.starts_with("pre-restore-"))
            .collect();
        assert_eq!(aside.len(), 2, "{names:?}");
        assert!(live.join(aside[0]).join("signing.key").exists());
        assert!(
            !names.iter().any(|n| n.starts_with(".restore-staging")),
            "{names:?}"
        );
    }

    #[test]
    fn a_damaged_or_changed_backup_is_refused_and_changes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let (live, out) = (t.path().join("live"), t.path().join("b"));
        std::fs::create_dir_all(&live).unwrap();
        data(&live);
        backup(&live, &out).unwrap();
        let before = sum(&live.join(DB));
        // A changed key.
        let key = std::fs::read(out.join("secrets.key")).unwrap();
        std::fs::remove_file(out.join("secrets.key")).unwrap();
        std::fs::write(out.join("secrets.key"), [0u8; 32]).unwrap();
        assert!(
            restore(&live, &out, false)
                .unwrap_err()
                .contains("secrets.key does not match")
        );
        std::fs::remove_file(out.join("secrets.key")).unwrap();
        std::fs::write(out.join("secrets.key"), key).unwrap();
        // A trigger smuggled in, with the sum fixed.
        tamper(
            &out,
            "CREATE TRIGGER t AFTER INSERT ON users BEGIN DELETE FROM audit; END;",
        );
        assert!(
            restore(&live, &out, false)
                .unwrap_err()
                .contains("trigger t")
        );
        tamper(&out, "DROP TRIGGER t");
        // An audit record edited, with the sum fixed: the chain shows it; restoring it anyway needs the flag.
        tamper(&out, "UPDATE audit SET actor = 'mallory' WHERE id = 1");
        let e = restore(&live, &out, false).unwrap_err();
        assert!(
            e.contains("audit log is broken at record 1") && e.contains("--accept-broken-audit"),
            "{e}"
        );
        // Nothing was changed by the refusals.
        assert_eq!(sum(&live.join(DB)), before);
        let names: Vec<String> = std::fs::read_dir(&live)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !names
                .iter()
                .any(|n| n.starts_with("pre-restore") || n.starts_with(".restore")),
            "{names:?}"
        );
        assert!(restore(&live, &out, true).is_ok());
        // A missing manifest.
        std::fs::remove_file(out.join("manifest.json")).unwrap();
        assert!(
            restore(&live, &out, false)
                .unwrap_err()
                .contains("manifest")
        );
    }

    #[test]
    fn a_broken_audit_chain_does_not_stop_a_backup() {
        let t = tempfile::tempdir().unwrap();
        let (live, out) = (t.path().join("live"), t.path().join("b"));
        std::fs::create_dir_all(&live).unwrap();
        data(&live);
        Connection::open(live.join(DB))
            .unwrap()
            .execute("UPDATE audit SET detail = 'x' WHERE id = 2", [])
            .unwrap();
        let msg = backup(&live, &out).unwrap();
        assert!(
            msg.contains("warning: the audit log is broken at record 2"),
            "{msg}"
        );
        let m: J =
            serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(m["audit"]["broken_at"], 2);
    }
}
