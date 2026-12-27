//! API and agent-protocol tests over real HTTP against an in-process server. The agent side is *simulated* with the
//! same core library the real agent uses (key generation, request signing, job verification); the real agent binary
//! is exercised by `crates/opspilot-e2e`.

use super::*;
use clap::Parser;
use opspilot_core::policy::AgentPolicy;
use opspilot_core::protocol::*;
use opspilot_core::sign::{self, Signer};
use serde_json::{Value, json};

#[derive(Parser)]
struct T {
    #[command(flatten)]
    s: Settings,
}

pub struct Srv {
    pub base: String,
    pub state: Shared,
    pub dir: tempfile::TempDir,
    _rt: tokio::runtime::Runtime,
}

pub fn start() -> Srv {
    start_in(tempfile::tempdir().unwrap())
}

/// A server on a prepared data directory (for example one holding an older release's database).
pub fn start_in(dir: tempfile::TempDir) -> Srv {
    let settings = T::try_parse_from(["t", "--data-dir", dir.path().to_str().unwrap()])
        .unwrap()
        .s;
    let transport = settings.transport().unwrap();
    let db = store::open(&dir.path().join("state.db")).unwrap();
    let signer = crypto::load_signer(dir.path()).unwrap();
    let state = AppState::new(
        settings,
        transport,
        db,
        signer,
        crate::crypto::Sealer::from_bytes(&[9; 32]).unwrap(),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state.clone());
    rt.spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Srv {
        base: format!("http://127.0.0.1:{}", addr.port()),
        state,
        dir,
        _rt: rt,
    }
}

/// A second control plane on the same state directory, as after a restart: only the database carries over.
pub fn restart(srv: &Srv) -> Shared {
    let settings = T::try_parse_from(["t", "--data-dir", srv.dir.path().to_str().unwrap()])
        .unwrap()
        .s;
    let transport = settings.transport().unwrap();
    let db = store::open(&srv.dir.path().join("state.db")).unwrap();
    let signer = crypto::load_signer(srv.dir.path()).unwrap();
    AppState::new(
        settings,
        transport,
        db,
        signer,
        crate::crypto::Sealer::from_bytes(&[9; 32]).unwrap(),
    )
}

/// A browser-like client: session cookie + CSRF header, or a Bearer token.
pub struct Client {
    pub base: String,
    agent: ureq::Agent,
    pub cookie: Option<String>,
    pub csrf: Option<String>,
    pub bearer: Option<String>,
}

impl Client {
    pub fn new(base: &str) -> Client {
        Client {
            base: base.into(),
            agent: ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .new_agent(),
            cookie: None,
            csrf: None,
            bearer: None,
        }
    }

    pub fn call(&mut self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let url = format!("{}{path}", self.base);
        let mut req = ureq::http::Request::builder().method(method).uri(&url);
        if let Some(c) = &self.cookie {
            req = req.header("cookie", c);
        }
        if let Some(c) = &self.csrf {
            req = req.header("x-csrf-token", c);
        }
        if let Some(b) = &self.bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        let req = req.header("content-type", "application/json");
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let mut res = self.agent.run(req.body(body).unwrap()).unwrap();
        if let Some(sc) = res
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
        {
            self.cookie = Some(sc.split(';').next().unwrap().to_string());
        }
        let status = res.status().as_u16();
        let text = res.body_mut().read_to_string().unwrap_or_default();
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        if let Some(c) = v
            .get("csrf_token")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
        {
            self.csrf = Some(c.into());
        }
        (status, v)
    }
    pub fn get(&mut self, p: &str) -> (u16, Value) {
        self.call("GET", p, None)
    }
    pub fn post(&mut self, p: &str, b: Value) -> (u16, Value) {
        self.call("POST", p, Some(b))
    }
}

/// An admin session on a fresh server.
pub fn admin(srv: &Srv) -> Client {
    let token = prepare_setup(&srv.state).unwrap().unwrap();
    let mut c = Client::new(&srv.base);
    let (s, v) = c.post(
        "/api/v1/setup",
        json!({"token": token, "username": "admin", "password": "correct horse battery"}),
    );
    assert_eq!(s, 200, "{v}");
    c
}

/// A simulated agent: real keys and signatures, scripted behaviour.
pub struct SimAgent {
    pub base: String,
    pub id: String,
    pub key: Signer,
    pub cp_key: Vec<u8>,
    http: ureq::Agent,
}

pub fn host() -> HostInfo {
    HostInfo {
        hostname: "web-1".into(),
        os: "Linux".into(),
        kernel: "6.8".into(),
        arch: "x86_64".into(),
        agent_version: "test".into(),
        protocol: PROTOCOL,
    }
}

impl SimAgent {
    pub fn enroll(base: &str, token: &str) -> Result<SimAgent, (u16, Value)> {
        let http = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .new_agent();
        let (key, _) = Signer::generate();
        let req = EnrollRequest {
            token: token.into(),
            public_key: sign::b64(&key.public_key()),
            host: host(),
        };
        let mut res = http
            .post(format!("{base}/agent/v1/enroll"))
            .send_json(&req)
            .unwrap();
        let status = res.status().as_u16();
        let v: Value = res.body_mut().read_json().unwrap();
        if status != 200 {
            return Err((status, v));
        }
        let r: EnrollResponse = serde_json::from_value(v).unwrap();
        Ok(SimAgent {
            base: base.into(),
            id: r.agent_id,
            key,
            cp_key: sign::unb64(&r.control_plane_key).unwrap(),
            http,
        })
    }

    /// A signed request; `time`, `nonce` and `sig_override` let tests forge or replay.
    pub fn raw(
        &self,
        path: &str,
        body: &Value,
        time: i64,
        nonce: &str,
        key: Option<&Signer>,
    ) -> (u16, Value) {
        let b = body.to_string();
        let sig = key.unwrap_or(&self.key).sign(&sign::request_message(
            "POST",
            path,
            time,
            nonce,
            b.as_bytes(),
        ));
        let mut res = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .header(H_AGENT, &self.id)
            .header(H_TIME, time.to_string())
            .header(H_NONCE, nonce)
            .header(H_SIGNATURE, sig)
            .send(b)
            .unwrap();
        let status = res.status().as_u16();
        (status, res.body_mut().read_json().unwrap_or(Value::Null))
    }

    pub fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        let nonce = opspilot_core::hex(&crypto::random_bytes::<16>());
        self.raw(path, body, store::now(), &nonce, None)
    }

    pub fn heartbeat(&self, policy: &str) -> (u16, Value) {
        let p = AgentPolicy::parse(policy).unwrap();
        let hb = Heartbeat {
            host: host(),
            metrics: MetricSample {
                cpu_pct: 12.5,
                mem_used: 2 << 30,
                mem_total: 8 << 30,
                disks: vec![Disk {
                    mount: "/".into(),
                    used: 95,
                    total: 100,
                }],
                ..Default::default()
            },
            capabilities: p.capabilities(),
            services: vec![ServiceState {
                unit: "app.service".into(),
                state: "failed".into(),
            }],
        };
        self.post("/agent/v1/heartbeat", &serde_json::to_value(hb).unwrap())
    }

    pub fn poll(&self) -> Option<SignedJob> {
        let (s, v) = self.post("/agent/v1/poll", &json!({}));
        assert_eq!(s, 200, "{v}");
        serde_json::from_value::<PollResponse>(v).unwrap().job
    }

    pub fn finish(&self, job: &Job, status: ResultStatus, stdout: &str) -> (u16, Value) {
        let r = JobResult {
            job_id: job.id.clone(),
            status,
            exit_code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
            data: json!({"unit": "app.service"}),
            error: None,
            started_at: store::now(),
            finished_at: store::now(),
            truncated: false,
        };
        self.post("/agent/v1/result", &serde_json::to_value(r).unwrap())
    }
}

pub const POLICY: &str = "[execution]\nallow = [\"observe\", \"operate\", \"disruptive\"]\n[services]\nallowed = [\"app.service\"]\n[[logs]]\nname = \"app\"\nfile = \"/var/log/app.log\"\n";

/// Creates a server, enrolls a simulated agent and sends one heartbeat.
pub fn enrolled(srv: &Srv, c: &mut Client, name: &str) -> (i64, SimAgent) {
    let (s, v) = c.post(
        "/api/v1/servers",
        json!({"name": name, "labels": {"env": "prod"}}),
    );
    assert_eq!(s, 201, "{v}");
    let id = v["id"].as_i64().unwrap();
    let (s, e) = c.post(&format!("/api/v1/servers/{id}/enrollment"), json!({}));
    assert_eq!(s, 201, "{e}");
    let a = SimAgent::enroll(&srv.base, e["token"].as_str().unwrap()).unwrap();
    assert_eq!(a.heartbeat(POLICY).0, 200);
    (id, a)
}

#[test]
fn enrollment_heartbeat_and_inventory() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, agent) = enrolled(&srv, &mut c, "web-1");
    let (s, v) = c.get(&format!("/api/v1/servers/{id}"));
    assert_eq!(s, 200);
    assert_eq!(v["agent"]["status"], "online");
    assert_eq!(v["agent"]["hostname"], "web-1");
    assert_eq!(v["failed_services"], 1);
    assert!(
        v["capabilities"]["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "service.restart")
    );
    // The enrollment token is single use.
    let (_, e) = c.post(&format!("/api/v1/servers/{id}/enrollment"), json!({}));
    let tok = e["token"].as_str().unwrap().to_string();
    let agent2 = SimAgent::enroll(&srv.base, &tok).unwrap();
    let (s, v) = SimAgent::enroll(&srv.base, &tok).err().unwrap();
    assert_eq!(
        (s, v["error"]["code"].as_str().unwrap()),
        (401, "invalid_enrollment_token")
    );
    // Re-enrollment replaced the key: the first agent is now unknown.
    let (s, v) = agent.heartbeat(POLICY);
    assert_eq!(
        (s, v["error"]["code"].as_str().unwrap()),
        (401, "unknown_agent")
    );
    assert_eq!(agent2.heartbeat(POLICY).0, 200);
    // Overview explains what needs attention.
    let (_, o) = c.get("/api/v1/overview");
    let reasons = o["attention"][0]["reasons"].to_string();
    assert!(
        reasons.contains("failed service(s): app.service") && reasons.contains("disk / at 95 %"),
        "{o}"
    );
    let (s, m) = c.get(&format!("/api/v1/servers/{id}/metrics?range=1h"));
    assert_eq!(s, 200);
    assert_eq!(m["points"].as_array().unwrap().len(), 1, "{m}");
    assert_eq!(
        c.get(&format!("/api/v1/servers/{id}/metrics?range=2y")).0,
        400
    );
}

#[test]
fn signed_requests_resist_replay_skew_and_forgery() {
    let srv = start();
    let mut c = admin(&srv);
    let (_, a) = enrolled(&srv, &mut c, "db-1");
    let now = store::now();
    let n = "00112233445566778899aabbccddeeff";
    assert_eq!(a.raw("/agent/v1/poll", &json!({}), now, n, None).0, 200);
    let (s, v) = a.raw("/agent/v1/poll", &json!({}), now, n, None);
    assert_eq!((s, v["error"]["code"].as_str().unwrap()), (401, "replay"));
    let (s, v) = a.raw(
        "/agent/v1/poll",
        &json!({}),
        now - 3600,
        "ffeeddccbbaa99887766554433221100",
        None,
    );
    assert_eq!(
        (s, v["error"]["code"].as_str().unwrap()),
        (401, "clock_skew")
    );
    let (rogue, _) = Signer::generate();
    let (s, v) = a.raw(
        "/agent/v1/poll",
        &json!({}),
        now,
        "0123456789abcdef0123456789abcdef",
        Some(&rogue),
    );
    assert_eq!(
        (s, v["error"]["code"].as_str().unwrap()),
        (401, "bad_signature")
    );
    // A forged request must not burn the nonce: the genuine request with the same nonce still works.
    assert_eq!(
        a.raw(
            "/agent/v1/poll",
            &json!({}),
            now,
            "0123456789abcdef0123456789abcdef",
            None
        )
        .0,
        200
    );
    let (s, _) = a.raw("/agent/v1/poll", &json!({}), now, "short", None);
    assert_eq!(s, 401);
}

#[test]
fn execution_round_trip_with_policy_and_signed_jobs() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, a) = enrolled(&srv, &mut c, "app-1");
    // Disruptive actions need the typed server name.
    let req = json!({"server_id": id, "action": "service.restart", "params": {"unit": "app.service"}, "reason": "stuck"});
    let (s, v) = c.post("/api/v1/executions", req.clone());
    assert_eq!(
        (s, v["error"]["code"].as_str().unwrap()),
        (428, "confirmation_required")
    );
    let mut req2 = req.clone();
    req2["confirm"] = json!("app-1");
    let (s, e) = c.post("/api/v1/executions", req2);
    assert_eq!(s, 201, "{e}");
    assert_eq!(e["status"], "queued");
    assert!(
        e["decision"]
            .as_str()
            .unwrap()
            .contains("role admin ≥ required admin"),
        "{e}"
    );
    // Not advertised by the agent: refused before queueing, with the reason.
    let (s, v) = c.post("/api/v1/executions", json!({"server_id": id, "action": "service.restart", "params": {"unit": "sshd.service"}, "confirm": "app-1"}));
    assert_eq!(
        (s, v["error"]["code"].as_str().unwrap()),
        (409, "not_allowed_by_agent")
    );
    let (s, _) = c.post(
        "/api/v1/executions",
        json!({"server_id": id, "action": "shell.exec", "params": {"cmd": "id"}}),
    );
    assert_eq!(s, 422);
    // The agent receives a job signed by the control plane, addressed to it.
    let sj = a.poll().expect("a job");
    assert!(sign::verify(
        &a.cp_key,
        &sign::job_message(&sj.job),
        &sj.signature
    ));
    assert_eq!(
        (sj.job.agent_id.as_str(), sj.job.action.as_str()),
        (a.id.as_str(), "service.restart")
    );
    assert_eq!(
        c.get(&format!("/api/v1/executions/{}", e["id"])).1["status"],
        "dispatched"
    );
    assert_eq!(
        a.finish(&sj.job, ResultStatus::Succeeded, "restarted").0,
        200
    );
    let (_, done) = c.get(&format!("/api/v1/executions/{}", e["id"]));
    assert_eq!(
        (
            done["status"].as_str().unwrap(),
            done["stdout"].as_str().unwrap()
        ),
        ("succeeded", "restarted")
    );
    // A repeated delivery is acknowledged and changes nothing.
    let (_, again) = a.finish(&sj.job, ResultStatus::Failed, "late");
    assert_eq!(again["accepted"], false);
    assert_eq!(
        c.get(&format!("/api/v1/executions/{}", e["id"])).1["status"],
        "succeeded"
    );
    // Another agent cannot report this job.
    let (_, b) = enrolled(&srv, &mut c, "app-2");
    assert_eq!(b.finish(&sj.job, ResultStatus::Failed, "x").0, 404);
    // History filters.
    let (_, h) = c.get(&format!(
        "/api/v1/executions?server_id={id}&status=succeeded"
    ));
    assert_eq!(h["items"].as_array().unwrap().len(), 1);
}

#[test]
fn roles_tokens_csrf_and_emergency_stop() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, a) = enrolled(&srv, &mut c, "web-1");
    for (u, r) in [("op", "operator"), ("view", "viewer")] {
        assert_eq!(
            c.post(
                "/api/v1/users",
                json!({"username": u, "role": r, "password": "initial password 1"})
            )
            .0,
            201
        );
    }
    let login = |u: &str| {
        let mut x = Client::new(&srv.base);
        assert_eq!(
            x.post(
                "/api/v1/auth/login",
                json!({"username": u, "password": "initial password 1"})
            )
            .0,
            200
        );
        assert_eq!(x.post("/api/v1/auth/password", json!({"current_password": "initial password 1", "new_password": "a new password 2"})).0, 204);
        x
    };
    let mut op = login("op");
    let mut view = login("view");
    let observe = json!({"server_id": id, "action": "logs.tail", "params": {"source": "app"}});
    assert_eq!(
        view.post("/api/v1/executions", observe.clone()).0,
        403,
        "viewers never execute"
    );
    assert_eq!(op.post("/api/v1/executions", observe.clone()).0, 201);
    let restart = json!({"server_id": id, "action": "service.restart", "params": {"unit": "app.service"}, "confirm": "web-1"});
    let (s, v) = op.post("/api/v1/executions", restart.clone());
    assert_eq!(s, 403, "disruptive needs admin by default: {v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("need the admin role")
    );
    // The admin lowers the policy; the operator may now restart.
    assert_eq!(
        c.call(
            "PUT",
            "/api/v1/system/policy",
            Some(json!({"required_role": {"disruptive": "operator"}}))
        )
        .0,
        200
    );
    assert_eq!(
        c.call(
            "PUT",
            "/api/v1/system/policy",
            Some(json!({"required_role": {"observe": "viewer"}}))
        )
        .0,
        400
    );
    assert_eq!(op.post("/api/v1/executions", restart.clone()).0, 201);
    // CSRF: a session without the header is refused.
    let csrf = op.csrf.take();
    assert_eq!(op.post("/api/v1/executions", observe.clone()).0, 403);
    op.csrf = csrf;
    // Bearer tokens need no CSRF and cannot mint tokens.
    let (s, t) = op.post(
        "/api/v1/tokens",
        json!({"name": "cli", "expires_in_days": 30}),
    );
    assert_eq!(s, 201, "{t}");
    let mut cli = Client::new(&srv.base);
    cli.bearer = Some(t["token"].as_str().unwrap().into());
    assert_eq!(cli.get("/api/v1/auth/me").1["user"]["username"], "op");
    assert_eq!(cli.post("/api/v1/executions", observe.clone()).0, 201);
    assert_eq!(cli.post("/api/v1/tokens", json!({"name": "x"})).0, 403);
    assert_eq!(
        op.call("DELETE", &format!("/api/v1/tokens/{}", t["id"]), None)
            .0,
        204
    );
    assert_eq!(
        cli.get("/api/v1/auth/me").0,
        401,
        "a deleted token stops working"
    );
    // Emergency stop: requests refused with the reason, polls hand out nothing, queued work waits.
    assert_eq!(
        op.post("/api/v1/system/emergency-stop", json!({"enabled": true}))
            .0,
        403
    );
    assert_eq!(
        c.post(
            "/api/v1/system/emergency-stop",
            json!({"enabled": true, "reason": "incident 42"})
        )
        .0,
        200
    );
    let (s, v) = op.post("/api/v1/executions", observe.clone());
    assert_eq!(s, 423);
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("incident 42")
    );
    assert!(
        a.poll().is_none(),
        "nothing is dispatched during an emergency stop"
    );
    assert_eq!(
        c.post("/api/v1/system/emergency-stop", json!({"enabled": false}))
            .0,
        200
    );
    assert!(a.poll().is_some());
    // Cancel: queued only.
    let (_, q) = op.post("/api/v1/executions", observe.clone());
    assert_eq!(
        op.post(&format!("/api/v1/executions/{}/cancel", q["id"]), json!({}))
            .1["status"],
        "cancelled"
    );
    // Audit is admin-only and records denials.
    assert_eq!(op.get("/api/v1/audit").0, 403);
    let (_, audit) = c.get("/api/v1/audit?limit=200");
    let s = audit.to_string();
    assert!(
        s.contains("emergency_stop_on") && s.contains("\"outcome\":\"denied\""),
        "{s}"
    );
}

#[test]
fn revocation_cuts_the_agent_off_and_cancels_its_queue() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, a) = enrolled(&srv, &mut c, "web-9");
    let (_, e) = c.post(
        "/api/v1/executions",
        json!({"server_id": id, "action": "system.info"}),
    );
    assert_eq!(
        c.post(&format!("/api/v1/servers/{id}/revoke"), json!({})).0,
        428
    );
    assert_eq!(
        c.post(
            &format!("/api/v1/servers/{id}/revoke"),
            json!({"confirm": "web-9"})
        )
        .0,
        200
    );
    let (s, v) = a.post("/agent/v1/poll", &json!({}));
    assert_eq!(
        (s, v["error"]["code"].as_str().unwrap()),
        (401, "agent_revoked")
    );
    assert_eq!(
        c.get(&format!("/api/v1/executions/{}", e["id"])).1["status"],
        "cancelled"
    );
    let (s, v) = c.post(
        "/api/v1/executions",
        json!({"server_id": id, "action": "system.info"}),
    );
    assert_eq!(s, 409, "{v}");
}

#[test]
fn lost_jobs_are_never_reported_as_success() {
    let srv = start();
    let mut c = admin(&srv);
    let (id, a) = enrolled(&srv, &mut c, "web-3");
    let (_, e) = c.post(
        "/api/v1/executions",
        json!({"server_id": id, "action": "system.info"}),
    );
    let sj = a.poll().unwrap();
    // The agent disappears; the deadline passes.
    let later = store::now() + 10_000;
    crate::engine::sweep_jobs(&srv.state.db(), later).unwrap();
    let (_, v) = c.get(&format!("/api/v1/executions/{}", e["id"]));
    assert_eq!(v["status"], "lost");
    assert!(v["error"].as_str().unwrap().contains("outcome is unknown"));
    // If the agent comes back with the real result, it is recorded.
    assert_eq!(
        a.finish(&sj.job, ResultStatus::Succeeded, "late but real")
            .0,
        200
    );
    assert_eq!(
        c.get(&format!("/api/v1/executions/{}", e["id"])).1["status"],
        "succeeded"
    );
    // A queued job for an agent that never polls expires; nothing ran.
    let (_, q) = c.post(
        "/api/v1/executions",
        json!({"server_id": id, "action": "system.info"}),
    );
    crate::engine::sweep_jobs(&srv.state.db(), later).unwrap();
    assert_eq!(
        c.get(&format!("/api/v1/executions/{}", q["id"])).1["status"],
        "expired"
    );
}

#[test]
fn checks_validation_and_web_guards() {
    let srv = start();
    let mut c = admin(&srv);
    assert_eq!(
        c.post(
            "/api/v1/checks",
            json!({"name": "site", "kind": "http", "target": "https://example.com/health"})
        )
        .0,
        201
    );
    assert_eq!(
        c.post(
            "/api/v1/checks",
            json!({"name": "db", "kind": "tcp", "target": "db.internal:5432", "interval_secs": 30})
        )
        .0,
        201
    );
    // The default timeout fits a 10 s interval (it was 10, which the interval rule refused).
    let short = c.post(
        "/api/v1/checks",
        json!({"name": "fast", "kind": "tcp", "target": "db.internal:5432", "interval_secs": 10}),
    );
    assert_eq!(short.0, 201, "{}", short.1);
    assert_eq!(short.1["timeout_secs"], 9);
    let fast = short.1["id"].as_i64().unwrap();
    assert_eq!(
        c.call(
            "DELETE",
            &format!("/api/v1/checks/{fast}"),
            Some(json!({"confirm": "fast"}))
        )
        .0,
        204
    );
    for bad in [
        json!({"name": "x", "kind": "http", "target": "file:///etc/passwd"}),
        json!({"name": "x", "kind": "tcp", "target": "db"}),
        json!({"name": "x", "kind": "icmp", "target": "a"}),
        json!({"name": "x", "kind": "http", "target": "https://a/", "interval_secs": 5}),
        json!({"name": "x", "kind": "http", "target": "https://a/", "interval_secs": 30, "timeout_secs": 30}),
    ] {
        assert_eq!(c.post("/api/v1/checks", bad.clone()).0, 400, "{bad}");
    }
    assert_eq!(
        c.get("/api/v1/checks").1["items"].as_array().unwrap().len(),
        2
    );
    // Host allow-list (DNS rebinding) and cross-origin writes.
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .new_agent();
    let r = agent
        .get(format!("{}/api/v1/overview", srv.base))
        .header("host", "evil.example")
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 421);
    let mut x = Client::new(&srv.base);
    x.cookie = c.cookie.clone();
    x.csrf = c.csrf.clone();
    let url = format!("{}/api/v1/groups", srv.base);
    let r = agent
        .post(&url)
        .header("origin", "https://evil.example")
        .header("cookie", x.cookie.clone().unwrap())
        .header("x-csrf-token", x.csrf.clone().unwrap())
        .header("content-type", "application/json")
        .send("{\"name\":\"g\"}")
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let r = agent
        .get(format!("{}/api/v1/overview", srv.base))
        .call()
        .unwrap();
    assert!(r.headers().get("content-security-policy").is_some());
    assert_eq!(r.status().as_u16(), 401);
}
