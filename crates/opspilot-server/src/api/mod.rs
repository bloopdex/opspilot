//! HTTP API v1 (docs/api.md). Every handler under /api/v1 except setup and login takes an
//! `Auth`, which validates the session (or a Bearer API token) on every request; unsafe methods with a session also need its
//! CSRF token. Errors are `{"error": {"code", "message", "details"?}}`.

mod access;
mod agent;
mod checks;
pub mod executions;
mod incidents;
pub mod inventory;
pub mod notifications;
pub mod procedures;
pub mod reports;
mod system;

pub use access::{local_reset, prepare_setup};

use crate::config::{Settings, Transport, strip_port};
use crate::crypto;
use crate::store;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{Connection, OptionalExtension, params};
use serde::de::DeserializeOwned;
use serde_json::{Value as Json_, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

pub const SESSION_COOKIE: &str = "opspilot_session";

pub struct AppState {
    pub settings: Settings,
    pub transport: Transport,
    pub hosts: Vec<String>,
    // shortcut: one shared connection serializes state queries (all sub-millisecond); jobs open their own.
    // Upgrade to a pool if request latency shows contention.
    db: Mutex<Connection>,
    pub signer: opspilot_core::sign::Signer,
    /// Seals notification channel URLs at rest.
    pub sealer: crate::crypto::Sealer,
    pub started: Instant,
    limits: Mutex<Windows>,
    pub dispatch: crate::engine::Dispatch,
    /// Agent request nonces seen within the clock-skew window: (agent id, nonce) → time.
    pub nonces: Mutex<HashMap<(String, String), i64>>,
    /// One audit verification at a time per server: each reads the whole log.
    pub verifying: std::sync::atomic::AtomicBool,
}

pub type Shared = Arc<AppState>;

/// Rate-limit windows: (bucket, client) → (window start, hits).
type Windows = HashMap<(&'static str, String), (i64, u32)>;

impl AppState {
    pub fn new(
        settings: Settings,
        transport: Transport,
        db: Connection,
        signer: opspilot_core::sign::Signer,
        sealer: crate::crypto::Sealer,
    ) -> Shared {
        let hosts = settings.accepted_hosts();
        Arc::new(AppState {
            settings,
            transport,
            hosts,
            db: Mutex::new(db),
            signer,
            sealer,
            started: Instant::now(),
            limits: Mutex::new(HashMap::new()),
            dispatch: crate::engine::Dispatch::default(),
            nonces: Mutex::new(HashMap::new()),
            verifying: Default::default(),
        })
    }

    pub fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Fixed-window limiter: false when `key` used more than `max` hits in the current `window` seconds.
    pub fn allow(&self, bucket: &'static str, key: &str, max: u32, window: i64) -> bool {
        let now = store::now();
        let mut m = self.limits.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() > 50_000 {
            m.retain(|_, (start, _)| now - *start < 3600);
        }
        let e = m.entry((bucket, key.to_string())).or_insert((now, 0));
        if now - e.0 >= window {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= max
    }
}

// ---------------------------------------------------------------------------------------------------------- errors

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Json_>,
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiError {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }
    pub fn bad_request(m: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", m)
    }
    pub fn not_found(what: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "not_found",
            format!("{what} not found"),
        )
    }
    pub fn conflict(m: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict", m)
    }
    pub fn forbidden(m: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", m)
    }
    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", "sign in first")
    }
    pub fn internal(m: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", m)
    }
    pub fn rate_limited() -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests; wait a minute and retry",
        )
    }
    pub fn confirmation(expected: &str) -> Self {
        Self::new(
            StatusCode::PRECONDITION_REQUIRED,
            "confirmation_required",
            format!("this action needs confirmation: send \"confirm\": {expected:?}"),
        )
    }

    pub fn unprocessable(m: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid", m)
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        eprintln!("opspilot-server: state database error: {e}");
        ApiError::internal("state database error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": { "code": self.code, "message": self.message } });
        if let Some(d) = self.details {
            body["error"]["details"] = d;
        }
        (self.status, Json(body)).into_response()
    }
}

/// JSON request body with JSON errors (axum's own rejection is plain text).
pub struct Body<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for Body<T> {
    type Rejection = ApiError;
    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(v)| Body(v))
            .map_err(|e| ApiError::bad_request(e.body_text()))
    }
}

/// Query string with JSON errors.
pub struct Q<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for Q<T> {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        axum::extract::Query::<T>::from_request_parts(parts, state)
            .await
            .map(|axum::extract::Query(v)| Q(v))
            .map_err(|e| ApiError::bad_request(e.body_text()))
    }
}

/// Runs blocking work (database drivers, Argon2) off the async workers.
pub async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::internal(format!("worker failed: {e}")))?
}

/// Requires `confirm` to equal `expected` (the resource's name): the dashboard asks the user to type it.
pub fn confirmed(confirm: &Option<String>, expected: &str) -> ApiResult<()> {
    match confirm {
        Some(c) if c == expected => Ok(()),
        _ => Err(ApiError::confirmation(expected)),
    }
}

/// Keyset pagination over descending ids.
#[derive(serde::Deserialize, Default)]
pub struct Page {
    pub limit: Option<u32>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<i64>,
}

impl Page {
    pub fn limit(&self) -> i64 {
        self.limit.unwrap_or(50).clamp(1, 200) as i64
    }
    pub fn before(&self) -> i64 {
        self.cursor.unwrap_or(i64::MAX)
    }
}

/// `{"items": [...], "next_cursor": id | null}` for rows fetched with `LIMIT limit + 1`.
pub fn paged(mut items: Vec<(i64, Json_)>, limit: i64) -> Json<Json_> {
    let next = if items.len() as i64 > limit {
        items.truncate(limit as usize);
        items.last().map(|(id, _)| *id)
    } else {
        None
    };
    Json(
        json!({ "items": items.into_iter().map(|(_, v)| v).collect::<Vec<_>>(), "next_cursor": next }),
    )
}

// ---------------------------------------------------------------------------------------------------------- auth

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "viewer" => Some(Role::Viewer),
            "operator" => Some(Role::Operator),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }
}

/// The signed-in user of this request, established from the session cookie on every request.
#[derive(Debug, Clone)]
pub struct Auth {
    pub user_id: i64,
    pub username: String,
    pub role: Role,
    pub token_hash: Vec<u8>,
    pub ip: String,
    /// Authenticated by an API token (Bearer) rather than a browser session.
    pub via_token: bool,
}

/// SQL: `col` (a server id) is within the scope bound as parameter `?n` (a JSON array of group ids, or NULL).
pub fn server_in_scope(col: &str, n: usize) -> String {
    format!(
        "(?{n} IS NULL OR {col} IN (SELECT id FROM servers WHERE group_id IN (SELECT value FROM json_each(?{n}))))"
    )
}

impl Auth {
    /// The server groups this user is limited to, as a JSON array for SQL; None means every server (3.0, FR-5).
    /// Admins are never limited.
    pub fn scope(&self, db: &Connection) -> rusqlite::Result<Option<String>> {
        if self.role == Role::Admin {
            return Ok(None);
        }
        let scoped: bool = db.query_row(
            "SELECT scoped FROM users WHERE id = ?1",
            [self.user_id],
            |r| r.get(0),
        )?;
        if !scoped {
            return Ok(None);
        }
        let ids: Vec<i64> = db
            .prepare_cached(
                "SELECT group_id FROM user_groups WHERE user_id = ?1 ORDER BY group_id",
            )?
            .query_map([self.user_id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some(
            serde_json::to_string(&ids).unwrap_or_else(|_| "[]".into()),
        ))
    }

    /// A server outside the user's scope is "not found": a scoped user does not learn that it exists.
    pub fn see_server(&self, db: &Connection, server: i64) -> ApiResult<()> {
        let scope = self.scope(db)?;
        if scope.is_none() {
            return Ok(());
        }
        let ok: bool = db.query_row(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM servers WHERE id = ?1 AND {})",
                server_in_scope("id", 2)
            ),
            params![server, scope],
            |r| r.get(0),
        )?;
        if ok {
            Ok(())
        } else {
            Err(ApiError::not_found("server"))
        }
    }

    pub fn require(&self, r: Role) -> ApiResult<()> {
        if self.role >= r {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "this needs the {} role",
                r.as_str()
            )))
        }
    }
}

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(name)?.strip_prefix('='))
}

/// The client address: the peer, or with --behind-proxy the address the proxy appended to X-Forwarded-For.
pub fn client_ip(state: &AppState, parts_headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if state.settings.behind_proxy
        && let Some(v) = parts_headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
        && let Some(last) = v.rsplit(',').next()
    {
        return last.trim().to_string();
    }
    peer.map(|p| p.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn peer(parts: &Parts) -> Option<SocketAddr> {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
}

/// Paths a user who must change their password may still use.
/// (Relative to /api/v1: nested routers see the path without the prefix.)
const PASSWORD_CHANGE_PATHS: [&str; 3] = ["/auth/me", "/auth/password", "/auth/logout"];

impl FromRequestParts<Shared> for Auth {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &Shared) -> Result<Self, ApiError> {
        let ip = client_ip(state, &parts.headers, peer(parts));
        if let Some(bearer) = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        {
            return access::token_auth(state, bearer.trim(), ip);
        }
        let token = cookie(&parts.headers, SESSION_COOKIE).ok_or_else(ApiError::unauthorized)?;
        let th = crypto::token_hash(token);
        let now = store::now();
        let idle = state.settings.session_idle_minutes as i64 * 60;
        let db = state.db();
        let row = db
            .query_row(
                "SELECT s.user_id, u.username, u.role, s.csrf, s.last_seen, s.expires_at, u.disabled, u.must_change_password
                 FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?1",
                [&th],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, bool>(6)?,
                        r.get::<_, bool>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((user_id, username, role, csrf, last_seen, expires_at, disabled, must_change)) =
            row
        else {
            return Err(ApiError::unauthorized());
        };
        if disabled || now >= expires_at || now - last_seen >= idle {
            db.execute("DELETE FROM sessions WHERE token_hash = ?1", [&th])?;
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "session_expired",
                "your session ended; sign in again",
            ));
        }
        if !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) {
            let sent = parts
                .headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !crypto::same(sent, &csrf) {
                return Err(ApiError::forbidden("missing or wrong X-CSRF-Token header"));
            }
        }
        if must_change
            && !PASSWORD_CHANGE_PATHS.contains(&parts.uri.path().trim_start_matches("/api/v1"))
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "password_change_required",
                "change your password before continuing",
            ));
        }
        if now - last_seen >= 60 {
            db.execute(
                "UPDATE sessions SET last_seen = ?1 WHERE token_hash = ?2",
                rusqlite::params![now, &th],
            )?;
        }
        let role = Role::parse(&role)
            .ok_or_else(|| ApiError::internal("unknown role in the state database"))?;
        Ok(Auth {
            user_id,
            username,
            role,
            token_hash: th,
            ip,
            via_token: false,
        })
    }
}

/// The request's client address, for handlers without a session (login, setup).
pub struct ClientIp(pub String);

impl FromRequestParts<Shared> for ClientIp {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &Shared) -> Result<Self, ApiError> {
        Ok(ClientIp(client_ip(state, &parts.headers, peer(parts))))
    }
}

// ---------------------------------------------------------------------------------------------------------- router

pub fn router(state: Shared) -> Router {
    let api = Router::new()
        .merge(access::routes())
        .merge(inventory::routes())
        .merge(executions::routes())
        .merge(checks::routes())
        .merge(procedures::routes())
        .merge(incidents::routes())
        .merge(notifications::routes())
        .merge(reports::routes())
        .merge(system::routes())
        .fallback(|| async { ApiError::not_found("endpoint") });
    let mut app = Router::new()
        .route("/healthz", get(system::healthz))
        .route("/readyz", get(system::readyz))
        .nest("/api/v1", api)
        .nest("/agent/v1", agent::routes())
        .route("/api/{*rest}", post(api_not_found).get(api_not_found));
    if let Some(dir) = state.settings.web_dir.clone() {
        app = app.fallback(move |req: Request| crate::web::serve(dir.clone(), req));
    }
    app.layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

async fn api_not_found() -> ApiError {
    ApiError::not_found("endpoint")
}

/// Host check (DNS rebinding), Origin check for unsafe methods, a per-client request limit, and security headers.
async fn guard(State(state): State<Shared>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut res = match refuse(&state, &req, &path) {
        Some(e) => e.into_response(),
        None => next.run(req).await,
    };
    let h = res.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    set(
        h,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=()",
    );
    // 'unsafe-inline' for styles only: chart and popover libraries set style attributes. Scripts are 'self' only.
    set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
         connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    );
    if state.transport.secure_cookies() {
        set(h, "strict-transport-security", "max-age=31536000");
    }
    if path.starts_with("/api/") && !h.contains_key(header::CACHE_CONTROL) {
        set(h, "cache-control", "no-store");
    }
    res
}

/// Why a request is refused before routing, if it is.
fn refuse(state: &AppState, req: &Request, path: &str) -> Option<ApiError> {
    if path == "/healthz" || path == "/readyz" {
        return None;
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(|h| strip_port(h).to_ascii_lowercase());
    if !host.is_some_and(|h| state.hosts.contains(&h)) {
        return Some(ApiError::new(
            StatusCode::MISDIRECTED_REQUEST,
            "unknown_host",
            "this server does not answer to that host name; see --public-url and --allowed-hosts",
        ));
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        && let Some(o) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|o| o.to_str().ok())
        && !crate::config::url_host(o).is_some_and(|h| state.hosts.contains(&h))
    {
        return Some(ApiError::forbidden("cross-origin request refused"));
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let ip = client_ip(state, req.headers(), peer);
    if !state.allow("requests", &ip, 1200, 60) {
        return Some(ApiError::rate_limited());
    }
    None
}

/// The Set-Cookie value for a new session (or for clearing it with `max_age` 0).
pub fn session_cookie(state: &AppState, token: &str, max_age: i64) -> HeaderValue {
    let secure = if state.transport.secure_cookies() {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
    ))
    .expect("token is hex")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_and_roles() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; opspilot_session=abc; b=2"),
        );
        assert_eq!(cookie(&h, SESSION_COOKIE), Some("abc"));
        assert_eq!(cookie(&h, "opspilot"), None);
        assert!(Role::Admin > Role::Operator && Role::Operator > Role::Viewer);
        assert_eq!(Role::parse("operator"), Some(Role::Operator));
        assert!(confirmed(&Some("x".into()), "x").is_ok());
        assert!(confirmed(&Some("y".into()), "x").is_err());
        assert!(confirmed(&None, "x").is_err());
    }
}

#[cfg(test)]
mod tests_e2e;
#[cfg(test)]
mod tests_openapi;
#[cfg(test)]
mod tests_v2;
#[cfg(test)]
mod tests_v3;
#[cfg(test)]
mod tests_v4;
