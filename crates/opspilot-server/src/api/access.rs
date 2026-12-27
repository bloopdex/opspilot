//! Accounts: first-run setup, sign-in (lockout and rate limits), sign-out, password change, user administration.

use super::{ApiError, ApiResult, Auth, Body, ClientIp, Role, Shared, blocking, session_cookie};
use crate::crypto;
use crate::store::{self, Audit, audit, iso};
use axum::extract::{Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value as J, json};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/setup", get(setup_status).post(setup))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .route("/auth/password", post(change_password))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", patch(update_user))
        .route("/users/{id}/password", post(reset_password))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{id}", delete(delete_token))
}

const MAX_FAILURES: i64 = 5;
const LOCKOUT_SECS: i64 = 15 * 60;
const SETUP_TOKEN_KEY: &str = "setup_token_hash";

/// On a server without accounts: a one-time setup token, printed once on stderr and stored hashed.
pub fn prepare_setup(state: &Shared) -> rusqlite::Result<Option<String>> {
    let db = state.db();
    let users: i64 = db.query_row("SELECT count(*) FROM users", [], |r| r.get(0))?;
    if users > 0 {
        store::set_meta(&db, SETUP_TOKEN_KEY, None)?;
        return Ok(None);
    }
    let t = crypto::token();
    store::set_meta(
        &db,
        SETUP_TOKEN_KEY,
        Some(&opspilot_core::hex(&crypto::token_hash(&t))),
    )?;
    Ok(Some(t))
}

async fn setup_status(State(s): State<Shared>) -> ApiResult<Json<J>> {
    let needed = store::meta(&s.db(), SETUP_TOKEN_KEY)?.is_some();
    Ok(Json(json!({ "needed": needed })))
}

#[derive(Deserialize)]
struct SetupReq {
    token: String,
    username: String,
    password: String,
}

async fn setup(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    Body(r): Body<SetupReq>,
) -> ApiResult<Response> {
    if !s.allow("login", &ip, 10, 300) {
        return Err(ApiError::rate_limited());
    }
    validate_username(&r.username)?;
    crypto::password_policy(&r.username, &r.password).map_err(ApiError::bad_request)?;
    let stored = store::meta(&s.db(), SETUP_TOKEN_KEY)?
        .ok_or_else(|| ApiError::conflict("this server is already set up"))?;
    if !crypto::same(
        &opspilot_core::hex(&crypto::token_hash(r.token.trim())),
        &stored,
    ) {
        audit(
            &s.db(),
            Audit {
                actor: None,
                action: "setup",
                target: None,
                outcome: "denied",
                ip: Some(&ip),
                detail: Some("wrong setup token".into()),
            },
        );
        return Err(ApiError::forbidden(
            "wrong setup token; it is printed in the server's output at start",
        ));
    }
    let pw = r.password.clone();
    let hash = blocking(move || Ok(crypto::hash_password(&pw))).await?;
    let user_id = {
        let mut db = s.db();
        let tx = db.transaction()?;
        // Re-checked inside the transaction: two concurrent setups cannot both create an admin.
        if store::meta(&tx, SETUP_TOKEN_KEY)?.is_none() {
            return Err(ApiError::conflict("this server is already set up"));
        }
        let now = store::now();
        tx.execute(
            "INSERT INTO users (username, password_hash, role, created_at, password_changed_at) VALUES (?1, ?2, 'admin', ?3, ?3)",
            params![r.username, hash, now],
        )?;
        let id = tx.last_insert_rowid();
        store::set_meta(&tx, SETUP_TOKEN_KEY, None)?;
        tx.commit()?;
        id
    };
    audit(
        &s.db(),
        Audit {
            actor: Some(&r.username),
            action: "setup",
            target: Some(format!("user {}", r.username)),
            outcome: "ok",
            ip: Some(&ip),
            detail: Some("first administrator created".into()),
        },
    );
    start_session(&s, user_id, &ip, None)
}

fn validate_username(u: &str) -> ApiResult<()> {
    let ok = (1..=64).contains(&u.len())
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            "a username is 1–64 letters, digits, '.', '_', '-' or '@'",
        ))
    }
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn login(
    State(s): State<Shared>,
    ClientIp(ip): ClientIp,
    headers: axum::http::HeaderMap,
    Body(r): Body<LoginReq>,
) -> ApiResult<Response> {
    if !s.allow("login", &ip, 10, 300) {
        audit(
            &s.db(),
            Audit {
                actor: Some(&r.username),
                action: "login",
                target: None,
                outcome: "rate_limited",
                ip: Some(&ip),
                detail: None,
            },
        );
        return Err(ApiError::rate_limited());
    }
    let now = store::now();
    let user = s
        .db()
        .query_row(
            "SELECT id, password_hash, disabled, locked_until FROM users WHERE username = ?1",
            [&r.username],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            },
        )
        .optional()?;
    let (pw, hash) = (
        r.password.clone(),
        user.as_ref()
            .map_or_else(|| crypto::dummy_hash().to_string(), |u| u.1.clone()),
    );
    // Always verify (against a dummy hash for unknown users), so timing does not reveal which names exist.
    let password_ok = blocking(move || Ok(crypto::verify_password(&pw, &hash))).await?;
    let generic = || {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "wrong username or password, or the account is locked or disabled",
        )
    };
    let Some((id, _, disabled, locked_until)) = user else {
        audit(
            &s.db(),
            Audit {
                actor: Some(&r.username),
                action: "login",
                target: None,
                outcome: "denied",
                ip: Some(&ip),
                detail: Some("unknown user".into()),
            },
        );
        return Err(generic());
    };
    if locked_until.is_some_and(|t| t > now) {
        audit(
            &s.db(),
            Audit {
                actor: Some(&r.username),
                action: "login",
                target: None,
                outcome: "denied",
                ip: Some(&ip),
                detail: Some("account locked".into()),
            },
        );
        return Err(generic());
    }
    if !password_ok {
        let db = s.db();
        let failures: i64 = db.query_row(
            "UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?1 RETURNING failed_logins",
            [id],
            |r| r.get(0),
        )?;
        let detail = if failures >= MAX_FAILURES {
            db.execute(
                "UPDATE users SET failed_logins = 0, locked_until = ?1 WHERE id = ?2",
                params![now + LOCKOUT_SECS, id],
            )?;
            format!(
                "wrong password; account locked for {} minutes",
                LOCKOUT_SECS / 60
            )
        } else {
            "wrong password".into()
        };
        audit(
            &db,
            Audit {
                actor: Some(&r.username),
                action: "login",
                target: None,
                outcome: "denied",
                ip: Some(&ip),
                detail: Some(detail),
            },
        );
        return Err(generic());
    }
    if disabled {
        audit(
            &s.db(),
            Audit {
                actor: Some(&r.username),
                action: "login",
                target: None,
                outcome: "denied",
                ip: Some(&ip),
                detail: Some("account disabled".into()),
            },
        );
        return Err(generic());
    }
    s.db().execute(
        "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?1",
        [id],
    )?;
    audit(
        &s.db(),
        Audit {
            actor: Some(&r.username),
            action: "login",
            target: None,
            outcome: "ok",
            ip: Some(&ip),
            detail: None,
        },
    );
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.chars().take(200).collect::<String>());
    start_session(&s, id, &ip, ua)
}

/// A new session (a fresh token on every sign-in: no fixation), returned as an HttpOnly cookie.
fn start_session(s: &Shared, user_id: i64, ip: &str, ua: Option<String>) -> ApiResult<Response> {
    let (token, csrf) = (crypto::token(), crypto::token());
    let now = store::now();
    let max = s.settings.session_max_hours as i64 * 3600;
    let db = s.db();
    db.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now])?;
    db.execute(
        "INSERT INTO sessions (token_hash, user_id, csrf, created_at, last_seen, expires_at, ip, user_agent) VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7)",
        params![crypto::token_hash(&token), user_id, csrf, now, now + max, ip, ua],
    )?;
    let body = me_json(&db, user_id, &csrf)?;
    let mut res = Json(body).into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, session_cookie(s, &token, max));
    Ok(res)
}

fn me_json(db: &rusqlite::Connection, user_id: i64, csrf: &str) -> ApiResult<J> {
    Ok(db.query_row(
        "SELECT username, role, must_change_password, password_changed_at FROM users WHERE id = ?1",
        [user_id],
        |r| {
            Ok(json!({
                "user": { "id": user_id, "username": r.get::<_, String>(0)?, "role": r.get::<_, String>(1)?,
                          "must_change_password": r.get::<_, bool>(2)?, "password_changed_at": iso(r.get(3)?) },
                "csrf_token": csrf,
            }))
        },
    )?)
}

async fn logout(State(s): State<Shared>, a: Auth) -> ApiResult<Response> {
    let db = s.db();
    db.execute(
        "DELETE FROM sessions WHERE token_hash = ?1",
        [&a.token_hash],
    )?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "logout",
            target: None,
            outcome: "ok",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    let mut res = StatusCode::NO_CONTENT.into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&s, "", 0));
    Ok(res)
}

async fn me(State(s): State<Shared>, a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    if a.via_token {
        return Ok(Json(me_json(&db, a.user_id, "")?));
    }
    let csrf: String = db.query_row(
        "SELECT csrf FROM sessions WHERE token_hash = ?1",
        [&a.token_hash],
        |r| r.get(0),
    )?;
    Ok(Json(me_json(&db, a.user_id, &csrf)?))
}

#[derive(Deserialize)]
struct PasswordReq {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<PasswordReq>,
) -> ApiResult<StatusCode> {
    if !s.allow("password", &a.username, 10, 300) {
        return Err(ApiError::rate_limited());
    }
    crypto::password_policy(&a.username, &r.new_password).map_err(ApiError::bad_request)?;
    let hash: String = s.db().query_row(
        "SELECT password_hash FROM users WHERE id = ?1",
        [a.user_id],
        |r| r.get(0),
    )?;
    let (cur, new) = (r.current_password.clone(), r.new_password.clone());
    let new_hash = blocking(move || {
        if !crypto::verify_password(&cur, &hash) {
            return Err(ApiError::forbidden("the current password is wrong"));
        }
        Ok(crypto::hash_password(&new))
    })
    .await;
    let db = s.db();
    let new_hash = match new_hash {
        Ok(h) => h,
        Err(e) => {
            audit(
                &db,
                Audit {
                    actor: Some(&a.username),
                    action: "password_change",
                    target: None,
                    outcome: "denied",
                    ip: Some(&a.ip),
                    detail: Some("wrong current password".into()),
                },
            );
            return Err(e);
        }
    };
    db.execute(
        "UPDATE users SET password_hash = ?1, must_change_password = 0, password_changed_at = ?2 WHERE id = ?3",
        params![new_hash, store::now(), a.user_id],
    )?;
    // Every other session of this user ends, and their API tokens stop working: a token taken with the old
    // password must not outlive it.
    db.execute(
        "DELETE FROM sessions WHERE user_id = ?1 AND token_hash <> ?2",
        params![a.user_id, a.token_hash],
    )?;
    db.execute("DELETE FROM api_tokens WHERE user_id = ?1", [a.user_id])?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "password_change",
            target: None,
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some("other sessions and API tokens ended".into()),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

fn user_json(r: &rusqlite::Row) -> rusqlite::Result<J> {
    let now = store::now();
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "username": r.get::<_, String>(1)?, "role": r.get::<_, String>(2)?,
        "disabled": r.get::<_, bool>(3)?, "must_change_password": r.get::<_, bool>(4)?,
        "locked": r.get::<_, Option<i64>>(5)?.is_some_and(|t| t > now),
        "created_at": iso(r.get(6)?), "active_sessions": r.get::<_, i64>(7)?,
        "groups": if r.get::<_, bool>(8)? {
            serde_json::from_str::<J>(&r.get::<_, String>(9)?).unwrap_or(J::Null)
        } else {
            J::Null
        },
    }))
}

const USER_COLS: &str = "id, username, role, disabled, must_change_password, locked_until, created_at, \
    (SELECT count(*) FROM sessions s WHERE s.user_id = users.id AND s.expires_at > strftime('%s','now')), scoped, \
    (SELECT json_group_array(group_id) FROM user_groups ug WHERE ug.user_id = users.id)";

async fn list_users(State(s): State<Shared>, a: Auth) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    let db = s.db();
    let mut st = db.prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY username"))?;
    let items = st
        .query_map([], user_json)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct CreateUserReq {
    username: String,
    role: Role,
    /// Initial password; the user must change it at first sign-in.
    password: String,
}

async fn create_user(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<CreateUserReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    a.require(Role::Admin)?;
    validate_username(&r.username)?;
    crypto::password_policy(&r.username, &r.password).map_err(ApiError::bad_request)?;
    let pw = r.password.clone();
    let hash = blocking(move || Ok(crypto::hash_password(&pw))).await?;
    let db = s.db();
    let now = store::now();
    let res = db.execute(
        "INSERT INTO users (username, password_hash, role, must_change_password, created_at, password_changed_at) VALUES (?1, ?2, ?3, 1, ?4, ?4)",
        params![r.username, hash, r.role.as_str(), now],
    );
    if let Err(rusqlite::Error::SqliteFailure(e, _)) = &res
        && e.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return Err(ApiError::conflict(format!(
            "a user named {:?} exists",
            r.username
        )));
    }
    res?;
    let id = db.last_insert_rowid();
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "user_create",
            target: Some(format!("user {}", r.username)),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!("role {}", r.role.as_str())),
        },
    );
    let u = db.query_row(
        &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
        [id],
        user_json,
    )?;
    Ok((StatusCode::CREATED, Json(u)))
}

#[derive(Deserialize)]
struct UpdateUserReq {
    role: Option<Role>,
    disabled: Option<bool>,
    /// Clears a lockout after failed sign-ins.
    unlock: Option<bool>,
    /// The server groups the user is limited to (3.0); null removes the limit, [] allows no server.
    #[serde(default, deserialize_with = "groups_or_null")]
    groups: Option<Option<Vec<i64>>>,
}

/// An absent field (None) differs from an explicit null (Some(None)).
fn groups_or_null<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<Vec<i64>>>, D::Error> {
    Option::<Vec<i64>>::deserialize(d).map(Some)
}

async fn update_user(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<UpdateUserReq>,
) -> ApiResult<Json<J>> {
    a.require(Role::Admin)?;
    let mut db = s.db();
    let tx = db.transaction()?;
    let (name, role, disabled): (String, String, bool) = tx
        .query_row(
            "SELECT username, role, disabled FROM users WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("user"))?;
    let new_role = r.role.map_or(role.clone(), |x| x.as_str().to_string());
    let new_disabled = r.disabled.unwrap_or(disabled);
    if role == "admin" && !disabled && (new_role != "admin" || new_disabled) {
        let admins: i64 = tx.query_row(
            "SELECT count(*) FROM users WHERE role = 'admin' AND disabled = 0",
            [],
            |r| r.get(0),
        )?;
        if admins <= 1 {
            return Err(ApiError::conflict(
                "this is the last active administrator; promote another user first",
            ));
        }
    }
    tx.execute(
        "UPDATE users SET role = ?1, disabled = ?2 WHERE id = ?3",
        params![new_role, new_disabled, id],
    )?;
    if r.unlock == Some(true) {
        tx.execute(
            "UPDATE users SET locked_until = NULL, failed_logins = 0 WHERE id = ?1",
            [id],
        )?;
    }
    if let Some(groups) = &r.groups {
        for g in groups.iter().flatten() {
            if !tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM groups WHERE id = ?1)",
                [g],
                |r| r.get::<_, bool>(0),
            )? {
                return Err(ApiError::unprocessable(format!("no group #{g}")));
            }
        }
        tx.execute("DELETE FROM user_groups WHERE user_id = ?1", [id])?;
        for g in groups.iter().flatten() {
            tx.execute(
                "INSERT OR IGNORE INTO user_groups (user_id, group_id) VALUES (?1, ?2)",
                params![id, g],
            )?;
        }
        tx.execute(
            "UPDATE users SET scoped = ?1 WHERE id = ?2",
            params![groups.is_some(), id],
        )?;
    }
    // A role change or disabling ends the user's sessions, so the new rights apply at once.
    if new_role != role || new_disabled != disabled {
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", [id])?;
    }
    tx.commit()?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "user_update",
            target: Some(format!("user {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!(
                "role {new_role}, disabled {new_disabled}{}{}",
                if r.unlock == Some(true) {
                    ", unlocked"
                } else {
                    ""
                },
                match &r.groups {
                    Some(Some(g)) => format!(", limited to groups {g:?}"),
                    Some(None) => ", not limited to groups".into(),
                    None => String::new(),
                }
            )),
        },
    );
    Ok(Json(db.query_row(
        &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
        [id],
        user_json,
    )?))
}

#[derive(Deserialize)]
struct ResetReq {
    password: String,
}

async fn reset_password(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
    Body(r): Body<ResetReq>,
) -> ApiResult<StatusCode> {
    a.require(Role::Admin)?;
    let name: String = s
        .db()
        .query_row("SELECT username FROM users WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| ApiError::not_found("user"))?;
    crypto::password_policy(&name, &r.password).map_err(ApiError::bad_request)?;
    let pw = r.password.clone();
    let hash = blocking(move || Ok(crypto::hash_password(&pw))).await?;
    let db = s.db();
    db.execute(
        "UPDATE users SET password_hash = ?1, must_change_password = 1, locked_until = NULL, failed_logins = 0, password_changed_at = ?2 WHERE id = ?3",
        params![hash, store::now(), id],
    )?;
    db.execute("DELETE FROM sessions WHERE user_id = ?1", [id])?;
    db.execute("DELETE FROM api_tokens WHERE user_id = ?1", [id])?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "user_password_reset",
            target: Some(format!("user {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some("must change at next sign-in; sessions and API tokens ended".into()),
        },
    );
    Ok(StatusCode::NO_CONTENT)
}

/// `opspilot-server reset-password`: the local recovery path (whoever can write the data directory owns the server).
pub fn local_reset(
    db: &rusqlite::Connection,
    username: &str,
    password: &str,
    create_admin: bool,
) -> Result<String, String> {
    validate_username(username).map_err(|e| e.message)?;
    crypto::password_policy(username, password)?;
    let hash = crypto::hash_password(password);
    let now = store::now();
    let n = db
        .execute(
            "UPDATE users SET password_hash = ?1, must_change_password = 0, locked_until = NULL, failed_logins = 0, disabled = 0, password_changed_at = ?2 WHERE username = ?3",
            params![hash, now, username],
        )
        .map_err(|e| e.to_string())?;
    let what = if n == 1 {
        for t in ["sessions", "api_tokens"] {
            db.execute(
                &format!(
                    "DELETE FROM {t} WHERE user_id = (SELECT id FROM users WHERE username = ?1)"
                ),
                [username],
            )
            .map_err(|e| e.to_string())?;
        }
        format!(
            "password of {username} reset, account unlocked and enabled, its sessions and API tokens ended"
        )
    } else if create_admin {
        db.execute(
            "INSERT INTO users (username, password_hash, role, created_at, password_changed_at) VALUES (?1, ?2, 'admin', ?3, ?3)",
            params![username, hash, now],
        )
        .map_err(|e| e.to_string())?;
        store::set_meta(db, SETUP_TOKEN_KEY, None).map_err(|e| e.to_string())?;
        format!("administrator {username} created")
    } else {
        return Err(format!(
            "no user {username:?}; pass --create-admin to create one"
        ));
    };
    audit(
        db,
        Audit {
            actor: None,
            action: "local_password_reset",
            target: Some(format!("user {username}")),
            outcome: "ok",
            ip: None,
            detail: Some(what.clone()),
        },
    );
    Ok(what)
}

// ---------------------------------------------------------------------------------------------------------- API tokens

/// Authenticates a Bearer API token (`opk_…`). Tokens carry their user's role; no CSRF (not a browser credential).
pub fn token_auth(s: &Shared, token: &str, ip: String) -> ApiResult<Auth> {
    let th = crypto::token_hash(token);
    let now = store::now();
    let db = s.db();
    let row = db
        .query_row(
            "SELECT t.id, u.id, u.username, u.role, t.expires_at, u.disabled, u.must_change_password, t.last_used_at
             FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?1",
            [&th],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, bool>(5)?,
                    r.get::<_, bool>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((tid, user_id, username, role, expires_at, disabled, must_change, last_used)) = row
    else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "unknown or revoked API token",
        ));
    };
    if now >= expires_at || disabled {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "the API token expired or its account is disabled",
        ));
    }
    if must_change {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "password_change_required",
            "change your password in the dashboard before using API tokens",
        ));
    }
    if last_used.is_none_or(|t| now - t >= 60) {
        db.execute(
            "UPDATE api_tokens SET last_used_at = ?1 WHERE id = ?2",
            params![now, tid],
        )?;
    }
    Ok(Auth {
        user_id,
        username,
        role: Role::parse(&role)
            .ok_or_else(|| ApiError::internal("unknown role in the state database"))?,
        token_hash: th,
        ip,
        via_token: true,
    })
}

async fn list_tokens(State(s): State<Shared>, a: Auth) -> ApiResult<Json<J>> {
    let db = s.db();
    let mut st = db.prepare(
        "SELECT id, name, created_at, expires_at, last_used_at FROM api_tokens WHERE user_id = ?1 ORDER BY id DESC",
    )?;
    let now = store::now();
    let items = st
        .query_map([a.user_id], |r| {
            let exp: i64 = r.get(3)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "created_at": iso(r.get(2)?),
                "expires_at": iso(exp), "expired": exp <= now,
                "last_used_at": store::iso_opt(r.get(4)?),
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct CreateTokenReq {
    name: String,
    /// Lifetime in days, 1–365 (default 90).
    expires_in_days: Option<i64>,
}

async fn create_token(
    State(s): State<Shared>,
    a: Auth,
    Body(r): Body<CreateTokenReq>,
) -> ApiResult<(StatusCode, Json<J>)> {
    if a.via_token {
        return Err(ApiError::forbidden(
            "an API token cannot create API tokens; sign in",
        ));
    }
    let name = r.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::bad_request("a token name has 1–64 characters"));
    }
    let days = r.expires_in_days.unwrap_or(90);
    if !(1..=365).contains(&days) {
        return Err(ApiError::bad_request("expires_in_days must be 1–365"));
    }
    let token = format!("opk_{}", crypto::token());
    let now = store::now();
    let db = s.db();
    let count: i64 = db.query_row(
        "SELECT count(*) FROM api_tokens WHERE user_id = ?1",
        [a.user_id],
        |r| r.get(0),
    )?;
    if count >= 20 {
        return Err(ApiError::conflict(
            "at most 20 API tokens per user; delete one first",
        ));
    }
    db.execute(
        "INSERT INTO api_tokens (user_id, name, token_hash, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![a.user_id, name, crypto::token_hash(&token), now, now + days * 86_400],
    )?;
    let id = db.last_insert_rowid();
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "token_create",
            target: Some(format!("token {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: Some(format!("expires in {days} days")),
        },
    );
    Ok((
        StatusCode::CREATED,
        Json(
            json!({ "id": id, "name": name, "token": token, "expires_at": iso(now + days * 86_400) }),
        ),
    ))
}

async fn delete_token(
    State(s): State<Shared>,
    a: Auth,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let db = s.db();
    let name: String = db
        .query_row(
            "DELETE FROM api_tokens WHERE id = ?1 AND user_id = ?2 RETURNING name",
            params![id, a.user_id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| ApiError::not_found("token"))?;
    audit(
        &db,
        Audit {
            actor: Some(&a.username),
            action: "token_delete",
            target: Some(format!("token {name}")),
            outcome: "ok",
            ip: Some(&a.ip),
            detail: None,
        },
    );
    Ok(StatusCode::NO_CONTENT)
}
