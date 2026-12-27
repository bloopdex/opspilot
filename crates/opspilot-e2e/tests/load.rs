//! Performance baselines (NFR-3, NFR-4), with the real binaries. Not part of the normal run; reproduce with:
//!
//! ```sh
//! cargo build --release --workspace
//! cargo test --release -p opspilot-e2e --test load -- --ignored --nocapture --test-threads 1
//! ```
//!
//! `LOAD_SECS` (default 180) and `FOOTPRINT_SECS` (default 120) set how long each measures; `AUDIT_RECORDS` (default
//! 20000) how many audit records the backup and verification timings run over. Results and the machine
//! they came from are recorded in docs/performance.md.

mod common;

use common::*;
use opspilot_core::policy::AgentPolicy;
use opspilot_core::protocol::*;
use opspilot_core::sign::{self, Signer};
use serde_json::{Value, json};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessesToUpdate, System};

const POLICY: &str = "[execution]\nallow = [\"observe\"]\n";

fn secs(var: &str, default: u64) -> u64 {
    std::env::var(var)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn http() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .new_agent()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Sets up the first administrator from the setup token the server prints.
fn admin(srv: &Proc, base: &str, ip: &str) -> Http {
    let token = srv
        .wait_line(|l| l.trim().len() == 64 && l.trim().bytes().all(|b| b.is_ascii_hexdigit()))
        .trim()
        .to_string();
    srv.wait_line(|l| l.contains("listening on"));
    let agent = http();
    let mut res = agent
        .post(format!("{base}/api/v1/setup"))
        .header("x-forwarded-for", ip)
        .send_json(
            json!({"token": token, "username": "admin", "password": "correct horse battery"}),
        )
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let cookie = res.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let me: Value = res.body_mut().read_json().unwrap();
    Http {
        base: base.into(),
        cookie,
        csrf: me["csrf_token"].as_str().unwrap().into(),
        agent,
    }
}

/// A simulated agent with its own client address (as through a proxy), real keys and signatures.
struct Sim {
    base: String,
    ip: String,
    id: String,
    key: Signer,
    http: ureq::Agent,
}

impl Sim {
    fn enroll(base: &str, ip: String, token: &str, name: &str) -> Sim {
        let http = http();
        let (key, _) = Signer::generate();
        let req = EnrollRequest {
            token: token.into(),
            public_key: sign::b64(&key.public_key()),
            host: HostInfo {
                hostname: name.into(),
                os: "Linux".into(),
                kernel: "6.8".into(),
                arch: "x86_64".into(),
                agent_version: env!("CARGO_PKG_VERSION").into(),
                protocol: PROTOCOL,
            },
        };
        let mut res = http
            .post(format!("{base}/agent/v1/enroll"))
            .header("x-forwarded-for", &ip)
            .send_json(&req)
            .unwrap();
        assert_eq!(res.status().as_u16(), 200, "enroll {name}");
        let r: EnrollResponse = res.body_mut().read_json().unwrap();
        Sim {
            base: base.into(),
            ip,
            id: r.agent_id,
            key,
            http,
        }
    }

    fn post(&self, path: &str, body: &Value) -> (u16, Value) {
        let b = body.to_string();
        let nonce = opspilot_core::hex(&rand_bytes());
        let t = now();
        let sig = self.key.sign(&sign::request_message(
            "POST",
            path,
            t,
            &nonce,
            b.as_bytes(),
        ));
        let res = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .header("x-forwarded-for", &self.ip)
            .header(H_AGENT, &self.id)
            .header(H_TIME, t.to_string())
            .header(H_NONCE, nonce)
            .header(H_SIGNATURE, sig)
            .send(b);
        // A connection the server closed (it stops at the end of the run) counts as status 0.
        let Ok(mut res) = res else {
            return (0, Value::Null);
        };
        let s = res.status().as_u16();
        (s, res.body_mut().read_json().unwrap_or(Value::Null))
    }

    fn heartbeat(&self, caps: &Value, n: u64) -> (u16, Value) {
        let body = json!({
            "host": {"hostname": self.id, "os": "Linux", "kernel": "6.8", "arch": "x86_64",
                     "agent_version": env!("CARGO_PKG_VERSION"), "protocol": PROTOCOL},
            "metrics": {"cpu_pct": (n % 100) as f64, "mem_used": 2u64 << 30, "mem_total": 8u64 << 30,
                        "swap_used": 0, "swap_total": 0, "load1": 0.5, "load5": 0.4, "load15": 0.3,
                        "uptime_secs": 1000 + n, "net_rx_bps": 1000.0, "net_tx_bps": 500.0, "process_count": 120,
                        "disks": [{"mount": "/", "used": 40, "total": 100}, {"mount": "/var", "used": 10, "total": 100}]},
            "capabilities": caps,
            "services": [{"unit": "app.service", "state": "active"}],
        });
        self.post("/agent/v1/heartbeat", &body)
    }
}

fn rand_bytes() -> [u8; 16] {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).unwrap();
    b
}

static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// Latencies in milliseconds, each with when it started (seconds into the run).
#[derive(Default)]
struct Lat(Mutex<Vec<(f64, f64)>>);

impl Lat {
    fn record(&self, from: Instant) {
        let at = from
            .duration_since(*START.get_or_init(Instant::now))
            .as_secs_f64();
        self.0
            .lock()
            .unwrap()
            .push((at, from.elapsed().as_secs_f64() * 1000.0));
    }
    fn time<T>(&self, f: impl FnOnce() -> T) -> T {
        let t = Instant::now();
        let r = f();
        self.record(t);
        r
    }
    /// When requests slower than 250 ms started, by 5-second bucket.
    fn slow(&self) -> String {
        let mut b = std::collections::BTreeMap::new();
        for (at, ms) in self.0.lock().unwrap().iter() {
            if *ms > 250.0 {
                *b.entry((*at as u64) / 5 * 5).or_insert(0) += 1;
            }
        }
        b.iter()
            .map(|(k, n)| format!("{k}s:{n}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
    /// (count, p50, p95, p99, max) in milliseconds.
    fn summary(&self) -> (usize, f64, f64, f64, f64) {
        let mut v: Vec<f64> = self.0.lock().unwrap().iter().map(|x| x.1).collect();
        v.sort_by(f64::total_cmp);
        let p = |q: f64| v[((v.len() as f64 * q).ceil() as usize).clamp(1, v.len()) - 1];
        (v.len(), p(0.50), p(0.95), p(0.99), *v.last().unwrap())
    }
}

/// Memory and CPU of a process over a period: (mean RSS MiB, max RSS MiB, CPU % of one core).
fn watch(pid: u32, for_secs: u64) -> (f64, f64, f64) {
    let pid = Pid::from_u32(pid);
    let mut sys = System::new();
    let refresh = |sys: &mut System| {
        sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    };
    refresh(&mut sys);
    let cpu0 = sys.process(pid).unwrap().accumulated_cpu_time();
    let t0 = Instant::now();
    let mut rss = vec![];
    while t0.elapsed() < Duration::from_secs(for_secs) {
        std::thread::sleep(Duration::from_secs(1));
        refresh(&mut sys);
        rss.push(sys.process(pid).unwrap().memory() as f64 / (1024.0 * 1024.0));
    }
    let cpu_ms = sys.process(pid).unwrap().accumulated_cpu_time() - cpu0;
    let mean = rss.iter().sum::<f64>() / rss.len() as f64;
    let max = rss.iter().copied().fold(0.0, f64::max);
    (
        mean,
        max,
        cpu_ms as f64 / t0.elapsed().as_millis() as f64 * 100.0,
    )
}

fn machine() -> String {
    let mut sys = System::new();
    sys.refresh_cpu_all();
    sys.refresh_memory();
    format!(
        "{} {}, {} ({} logical CPUs), {:.0} GiB RAM",
        System::name().unwrap_or_default(),
        System::os_version().unwrap_or_default(),
        sys.cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_default(),
        sys.cpus().len(),
        sys.total_memory() as f64 / f64::from(1 << 30)
    )
}

/// NFR-4: one control plane, 200 agents at a 15 s heartbeat (each also long-polling for jobs), while an operator
/// reads the dashboard's lists and runs an action every 3 s: p95 latency of the operator's requests under 100 ms.
#[test]
#[ignore = "benchmark; run by hand (see the file's header)"]
fn control_plane_with_200_agents() {
    const AGENTS: usize = 200;
    let tmp = tempfile::tempdir().unwrap();
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    // Behind a (simulated) proxy, so each agent has its own address, as on a real network.
    let srv = Proc::spawn(Command::new(bin("opspilot-server")).args([
        "serve",
        "--bind",
        &format!("127.0.0.1:{port}"),
        "--data-dir",
        tmp.path().to_str().unwrap(),
        "--behind-proxy",
        "--public-url",
        &format!("https://127.0.0.1:{port}"),
    ]));
    let op = admin(&srv, &base, "10.0.0.1");
    let call = |method: &str, path: &str, body: Value| {
        let req = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{base}/api/v1{path}"))
            .header("content-type", "application/json")
            .header("cookie", &op.cookie)
            .header("x-csrf-token", &op.csrf)
            .header("x-forwarded-for", "10.0.0.1")
            .body(body.to_string())
            .unwrap();
        let mut res = op.agent.run(req).unwrap();
        let s = res.status().as_u16();
        (
            s,
            res.body_mut().read_json::<Value>().unwrap_or(Value::Null),
        )
    };
    let caps = serde_json::to_value(AgentPolicy::parse(POLICY).unwrap().capabilities()).unwrap();
    let t = Instant::now();
    let mut sims = vec![];
    let mut ids = vec![];
    for i in 0..AGENTS {
        let name = format!("host-{i:03}");
        let (s, v) = call(
            "POST",
            "/servers",
            json!({"name": name, "labels": {"env": "load"}}),
        );
        assert_eq!(s, 201, "{v}");
        let id = v["id"].as_i64().unwrap();
        let (_, e) = call("POST", &format!("/servers/{id}/enrollment"), json!({}));
        let ip = format!("10.1.{}.{}", i / 250, i % 250 + 1);
        let sim = Sim::enroll(&base, ip, e["token"].as_str().unwrap(), &name);
        assert_eq!(sim.heartbeat(&caps, 0).0, 200);
        sims.push(Arc::new(sim));
        ids.push(id);
    }
    eprintln!(
        "set up {AGENTS} enrolled agents in {:.1} s",
        t.elapsed().as_secs_f64()
    );

    let stop = Arc::new(AtomicBool::new(false));
    START.get_or_init(Instant::now);
    // When the operator queued a job for each agent, to time its delivery.
    let queued_at: Arc<Mutex<std::collections::HashMap<usize, Instant>>> = Arc::default();
    let (hb, poll, res, api, exec) = (
        Arc::new(Lat::default()),
        Arc::new(Lat::default()),
        Arc::new(Lat::default()),
        Arc::new(Lat::default()),
        Arc::new(Lat::default()),
    );
    let errors = Arc::new(AtomicU64::new(0));
    let jobs_done = Arc::new(AtomicU64::new(0));
    let mut threads = vec![];
    for (i, sim) in sims.iter().enumerate() {
        // Heartbeats, spread over the 15 s period.
        let (sim1, stop1, hb1, err1, caps1) = (
            sim.clone(),
            stop.clone(),
            hb.clone(),
            errors.clone(),
            caps.clone(),
        );
        threads.push(std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis((i as u64 * 15_000) / AGENTS as u64));
            let mut n = 1;
            while !stop1.load(Ordering::Relaxed) {
                let next = Instant::now() + Duration::from_secs(15);
                if hb1.time(|| sim1.heartbeat(&caps1, n)).0 != 200 {
                    err1.fetch_add(1, Ordering::Relaxed);
                }
                n += 1;
                while Instant::now() < next && !stop1.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }));
        // Long-poll for jobs; answer each with a result.
        let q2 = queued_at.clone();
        let (sim2, stop2, poll2, res2, err2, done2) = (
            sim.clone(),
            stop.clone(),
            poll.clone(),
            res.clone(),
            errors.clone(),
            jobs_done.clone(),
        );
        threads.push(std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                let (s, v) = sim2.post("/agent/v1/poll", &json!({}));
                if stop2.load(Ordering::Relaxed) {
                    break;
                }
                if s != 200 {
                    err2.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                }
                let Some(job) = v["job"]["job"].as_object() else {
                    continue;
                };
                // Delivery: from the operator's request to the job in the agent's hands.
                if let Some(t) = q2.lock().unwrap().remove(&i) {
                    poll2.record(t);
                }
                let r = json!({"job_id": job["id"], "status": "succeeded", "exit_code": 0,
                               "stdout": "{\"hostname\": \"x\"}", "stderr": "", "data": {}, "error": null,
                               "started_at": now(), "finished_at": now(), "truncated": false});
                if res2.time(|| sim2.post("/agent/v1/result", &r)).0 != 200 {
                    err2.fetch_add(1, Ordering::Relaxed);
                } else {
                    done2.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    let secs_ = secs("LOAD_SECS", 180);
    let watcher = {
        let pid = srv.child.id();
        std::thread::spawn(move || watch(pid, secs_))
    };
    // The operator: dashboard reads every 250 ms, an action every 3 s.
    let t0 = Instant::now();
    let pages = [
        "/overview",
        "/servers",
        "/executions?limit=50",
        "/audit?limit=50",
    ];
    let (mut k, mut last_exec, mut queued) = (0usize, Instant::now(), 0u64);
    while t0.elapsed() < Duration::from_secs(secs_) {
        let (s, _) = api.time(|| call("GET", pages[k % pages.len()], Value::Null));
        if s != 200 {
            errors.fetch_add(1, Ordering::Relaxed);
        }
        k += 1;
        if last_exec.elapsed() >= Duration::from_secs(3) {
            last_exec = Instant::now();
            let id = ids[k % ids.len()];
            queued_at
                .lock()
                .unwrap()
                .insert(k % ids.len(), Instant::now());
            let (s, v) = exec.time(|| {
                call(
                    "POST",
                    "/executions",
                    json!({"server_id": id, "action": "system.info", "params": {}, "reason": "load test"}),
                )
            });
            assert_eq!(s, 201, "{v}");
            queued += 1;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    stop.store(true, Ordering::Relaxed);
    let (mean, max, cpu) = watcher.join().unwrap();
    drop(srv);
    for t in threads {
        let _ = t.join();
    }
    let line = |name: &str, l: &Lat| {
        let (n, p50, p95, p99, mx) = l.summary();
        eprintln!("| {name} | {n} | {p50:.1} | {p95:.1} | {p99:.1} | {mx:.1} |");
        p95
    };
    eprintln!("\nmachine: {}\n{AGENTS} agents, {secs_} s\n", machine());
    eprintln!("| Request | Count | p50 ms | p95 ms | p99 ms | max ms |\n|---|---|---|---|---|---|");
    let api95 = line("operator GET (overview, servers, executions, audit)", &api);
    line("operator POST /executions", &exec);
    line("agent heartbeat", &hb);
    line("job delivery (request to agent)", &poll);
    line("agent result", &res);
    eprintln!(
        "\nslower than 250 ms, by start time: heartbeats [{}] operator [{}] executions [{}]",
        hb.slow(),
        api.slow(),
        exec.slow()
    );
    eprintln!(
        "\nserver: RSS mean {mean:.1} MiB, max {max:.1} MiB; CPU {cpu:.1} % of one core; jobs queued {queued}, \
         results accepted {}; errors {}",
        jobs_done.load(Ordering::Relaxed),
        errors.load(Ordering::Relaxed)
    );
    assert_eq!(errors.load(Ordering::Relaxed), 0);
    assert!(api95 < 100.0, "NFR-4: p95 {api95:.1} ms");
}

/// NFR-3: the real agent at its 15 s heartbeat, idle (no jobs): RSS under 20 MB and under 1 % of one core.
#[test]
#[ignore = "benchmark; run by hand (see the file's header)"]
fn agent_idle_footprint() {
    let tmp = tempfile::tempdir().unwrap();
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let srv = Proc::spawn(Command::new(bin("opspilot-server")).args([
        "serve",
        "--bind",
        &format!("127.0.0.1:{port}"),
        "--data-dir",
        tmp.path().join("cp").to_str().unwrap(),
    ]));
    let op = admin(&srv, &base, "127.0.0.1");
    let (_, v) = op.call("POST", "/servers", json!({"name": "idle-1"}));
    let id = v["id"].as_i64().unwrap();
    let (_, e) = op.call("POST", &format!("/servers/{id}/enrollment"), json!({}));
    let policy = tmp.path().join("agent.toml");
    std::fs::write(&policy, POLICY).unwrap();
    let state = tmp.path().join("agent");
    let st = Command::new(bin("opspilot-agent"))
        .args([
            "enroll",
            "--url",
            &base,
            "--token",
            e["token"].as_str().unwrap(),
        ])
        .args([
            "--policy",
            policy.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st.success());
    let agent = Proc::spawn(Command::new(bin("opspilot-agent")).args([
        "run",
        "--policy",
        policy.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
    ]));
    // Warm-up: enrollment, the first samples and the first heartbeats.
    std::thread::sleep(Duration::from_secs(20));
    let secs_ = secs("FOOTPRINT_SECS", 120);
    let (mean, max, cpu) = watch(agent.child.id(), secs_);
    let (_, s) = op.call("GET", &format!("/servers/{id}"), Value::Null);
    assert_eq!(s["agent"]["status"], "online", "{s}");
    eprintln!(
        "\nmachine: {}\nagent idle for {secs_} s: RSS mean {mean:.1} MiB, max {max:.1} MiB; CPU {cpu:.2} % of one core",
        machine()
    );
    assert!(
        max < 20.0 * 1_000_000.0 / (1024.0 * 1024.0),
        "NFR-3 memory: {max:.1} MiB"
    );
    assert!(cpu < 1.0, "NFR-3 CPU: {cpu:.2} %");
}

/// Durations of the admin operations that read the whole database: audit verification (API and offline), backup,
/// restore and verification of the restored copy, after `AUDIT_RECORDS` (default 20000) audited changes.
#[test]
#[ignore = "benchmark; run by hand (see the file's header)"]
fn audit_backup_restore_durations() {
    let records = secs("AUDIT_RECORDS", 20_000) as usize;
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("cp");
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let srv = Proc::spawn(Command::new(bin("opspilot-server")).args([
        "serve",
        "--bind",
        &format!("127.0.0.1:{port}"),
        "--data-dir",
        data.to_str().unwrap(),
        "--behind-proxy",
        "--public-url",
        &format!("https://127.0.0.1:{port}"),
    ]));
    let op = admin(&srv, &base, "10.0.0.1");
    // Behind a (simulated) proxy, so the writers below spread over addresses and stay under the per-client limit.
    let patch = |path: &str, ip: &str, body: Value| {
        let req = ureq::http::Request::builder()
            .method("PATCH")
            .uri(format!("{base}/api/v1{path}"))
            .header("content-type", "application/json")
            .header("cookie", &op.cookie)
            .header("x-csrf-token", &op.csrf)
            .header("x-forwarded-for", ip)
            .body(body.to_string())
            .unwrap();
        op.agent.run(req).unwrap().status().as_u16()
    };
    let (code, g) = op.call("POST", "/groups", json!({"name": "bench"}));
    assert_eq!(code, 201, "{g}");
    let path = format!("/groups/{}", g["id"]);
    // Each group update is one audit record; 8 writers fill the log faster than one.
    let t = Instant::now();
    std::thread::scope(|sc| {
        for w in 0..8 {
            let (patch, path) = (&patch, &path);
            sc.spawn(move || {
                for i in (w..records).step_by(8) {
                    let ip = format!("10.1.{w}.{}", i / 8 % 200 + 1);
                    let code = patch(path, &ip, json!({"description": format!("rev {i}")}));
                    assert_eq!(code, 204);
                }
            });
        }
    });
    let fill = t.elapsed();
    let timed = |args: &[&str]| {
        let t = Instant::now();
        let o = Command::new(bin("opspilot-server"))
            .args(args)
            .output()
            .unwrap();
        let out =
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{args:?}: {out}");
        (t.elapsed(), out)
    };
    let t = Instant::now();
    let (code, v) = op.call("GET", "/audit/verify", Value::Null);
    let api = t.elapsed();
    assert!(code == 200 && v["intact"] == true, "{v}");
    let total = v["records"].as_u64().unwrap();
    assert!(total as usize >= records, "{v}");
    let d = data.to_str().unwrap();
    let (offline, _) = timed(&["verify-audit", "--data-dir", d]);
    let bk = tmp.path().join("backup");
    let (backup, _) = timed(&["backup", "--data-dir", d, "--out", bk.to_str().unwrap()]);
    let db_mib = std::fs::metadata(bk.join("state.db")).unwrap().len() as f64 / (1024.0 * 1024.0);
    let restored = tmp.path().join("restored");
    let r = restored.to_str().unwrap();
    let (restore, _) = timed(&["restore", "--data-dir", r, "--from", bk.to_str().unwrap()]);
    let (verify_restored, out) = timed(&["verify-audit", "--data-dir", r]);
    assert!(out.contains("record(s)"), "{out}");
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    eprintln!(
        "\nmachine: {}\n{total} audit records, database {db_mib:.1} MiB (filled in {:.1} s)\n",
        machine(),
        fill.as_secs_f64()
    );
    eprintln!("| Operation | ms |\n|---|---|");
    for (name, d) in [
        ("GET /audit/verify (server running)", api),
        ("verify-audit (offline command)", offline),
        ("backup (server running)", backup),
        ("restore into an empty directory", restore),
        ("verify-audit of the restored copy", verify_restored),
    ] {
        eprintln!("| {name} | {:.0} |", ms(d));
    }
}
