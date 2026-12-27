//! Real processes, real sockets, real metrics: the built control plane, agent and CLI against each other.
//! Nothing is mocked. Requires `cargo build --workspace` (CI does it first); a missing binary fails the test.

mod common;

use common::*;
use serde_json::{Value, json};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn cli(cfg: &Path, args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    let mut c = Command::new(bin("opspilot"));
    c.args(args)
        .env("OPSPILOT_CONFIG", cfg)
        .env_remove("OPSPILOT_URL")
        .env_remove("OPSPILOT_TOKEN");
    c.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

#[test]
fn control_plane_agent_and_cli_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("cp");
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let mut srv = Proc::spawn(Command::new(bin("opspilot-server")).args([
        "serve",
        "--bind",
        &format!("127.0.0.1:{port}"),
        "--data-dir",
        data.to_str().unwrap(),
    ]));
    // First start prints a one-time setup token.
    let token = srv
        .wait_line(|l| l.trim().len() == 64 && l.trim().bytes().all(|b| b.is_ascii_hexdigit()))
        .trim()
        .to_string();
    srv.wait_line(|l| l.contains("listening on"));

    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .new_agent();
    let mut res = agent
        .post(format!("{base}/api/v1/setup"))
        .send_json(
            json!({"token": token, "username": "admin", "password": "correct horse battery"}),
        )
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    let cookie = res
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let me: Value = res.body_mut().read_json().unwrap();
    let http = Http {
        base: base.clone(),
        cookie,
        csrf: me["csrf_token"].as_str().unwrap().into(),
        agent,
    };

    let (s, v) = http.call("POST", "/servers", json!({"name": "local-1"}));
    assert_eq!(s, 201, "{v}");
    let sid = v["id"].as_i64().unwrap();
    let (_, e) = http.call("POST", &format!("/servers/{sid}/enrollment"), json!({}));

    // The host's own policy: a named log source and a named command (argv, no shell).
    let log = tmp.path().join("app.log");
    std::fs::write(&log, "boot\nready\nrequest served\n").unwrap();
    let policy = tmp.path().join("agent.toml");
    std::fs::write(
        &policy,
        format!(
            "[execution]\nallow = [\"observe\", \"operate\"]\n\n[[logs]]\nname = \"app\"\nfile = {:?}\n\n[[commands]]\nname = \"git-version\"\nargv = [\"git\", \"--version\"]\nclass = \"observe\"\n",
            log.to_str().unwrap()
        ),
    )
    .unwrap();
    let state = tmp.path().join("agent-state");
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
    let run_agent = || {
        Proc::spawn(Command::new(bin("opspilot-agent")).args([
            "run",
            "--policy",
            policy.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
        ]))
    };
    let mut ag = run_agent();
    wait_until("the agent to come online with metrics", || {
        let (_, v) = http.call("GET", &format!("/servers/{sid}"), Value::Null);
        v["agent"]["status"] == "online" && v["metrics"]["mem_total"].as_u64().unwrap_or(0) > 0
    });

    // CLI: sign in (token minted), run actions, read results.
    let cfg = tmp.path().join("cli.json");
    let (code, out, err) = cli(
        &cfg,
        &[
            "--url",
            &base,
            "login",
            "--username",
            "admin",
            "--password-stdin",
        ],
        Some("correct horse battery\n"),
    );
    assert_eq!(code, 0, "{out}{err}");
    let (code, out, _) = cli(&cfg, &["servers", "list"], None);
    assert_eq!(code, 0);
    assert!(out.contains("local-1") && out.contains("online"), "{out}");
    let (code, out, err) = cli(
        &cfg,
        &["exec", "local-1", "logs.tail", "source=app", "lines=2"],
        None,
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.contains("ready\nrequest served") && out.contains("succeeded"),
        "{out}"
    );
    let (code, out, err) = cli(
        &cfg,
        &["exec", "local-1", "command.run", "name=git-version"],
        None,
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("git version"), "{out}");
    let (code, out, _) = cli(&cfg, &["exec", "local-1", "system.info"], None);
    assert_eq!(code, 0);
    assert!(out.contains("\"memory\""), "{out}");
    // Not allowed by this host: refused before queueing (exit 2) — and if forced through, the agent would refuse.
    let (code, _, err) = cli(
        &cfg,
        &[
            "exec",
            "local-1",
            "service.restart",
            "unit=nginx",
            "--confirm",
            "local-1",
        ],
        None,
    );
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("does not allow service.restart"), "{err}");

    // Control-plane restart: the agent reconnects by itself and work continues.
    srv.stop();
    let srv2 = server(&data, port);
    wait_until("the agent to reconnect", || {
        let (_, v) = http.call("GET", &format!("/servers/{sid}"), Value::Null);
        v["agent"]["status"] == "online"
    });
    let (code, out, err) = cli(
        &cfg,
        &["exec", "local-1", "logs.tail", "source=app", "lines=1"],
        None,
    );
    assert_eq!(code, 0, "{out}{err}");

    // Agent restart: the ledger and spool survive; new work runs.
    ag.stop();
    ag = run_agent();
    let (code, out, err) = cli(
        &cfg,
        &["exec", "local-1", "command.run", "name=git-version"],
        None,
    );
    assert_eq!(code, 0, "{out}{err}");

    // A procedure, saved from a file and run by the server's own engine through the real agent.
    let proc_file = tmp.path().join("check.json");
    std::fs::write(
        &proc_file,
        json!({"name": "check-local", "steps": [
            {"name": "tail", "server": "local-1", "action": "logs.tail", "params": {"source": "app", "lines": 1}},
            {"name": "git", "server": "local-1", "action": "command.run", "params": {"name": "git-version"}},
            {"name": "on failure", "server": "local-1", "action": "system.info", "when": "failure"}
        ]})
        .to_string(),
    )
    .unwrap();
    let p = proc_file.to_str().unwrap();
    let (code, out, err) = cli(&cfg, &["procedures", "apply", p], None);
    assert_eq!(code, 0, "{out}{err}");
    let (code, out, err) = cli(
        &cfg,
        &["procedures", "run", "check-local", "--dry-run"],
        None,
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("only if an earlier step failed"), "{out}");
    let (code, out, err) = cli(&cfg, &["procedures", "run", "check-local"], None);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        out.contains("on failure: skipped because no earlier step failed")
            && out.contains("run succeeded"),
        "{out}"
    );

    // Key rotation (3.0): asked by an admin, done by the agent at its next heartbeat; work continues on the new key.
    let old_key = std::fs::read(state.join("agent.key")).unwrap();
    let (s, v) = http.call("POST", &format!("/servers/{sid}/rotate-key"), json!({}));
    assert_eq!(s, 200, "{v}");
    wait_until("the agent to rotate its key", || {
        let (_, v) = http.call("GET", &format!("/servers/{sid}"), Value::Null);
        v["agent"]["key_rotated_at"].is_string()
    });
    assert_ne!(std::fs::read(state.join("agent.key")).unwrap(), old_key);
    assert!(!state.join("agent.key.new").exists());
    let (code, out, err) = cli(&cfg, &["exec", "local-1", "system.info"], None);
    assert_eq!(code, 0, "{out}{err}");

    // Maintenance and reports from the CLI.
    let (code, out, err) = cli(
        &cfg,
        &[
            "--json",
            "maintenance",
            "start",
            "patching",
            "--server",
            "local-1",
            "--minutes",
            "5",
        ],
        None,
    );
    assert_eq!(code, 0, "{out}{err}");
    let mid = serde_json::from_str::<Value>(&out).unwrap()["id"]
        .as_i64()
        .unwrap();
    let (code, out, _) = cli(&cfg, &["maintenance", "list"], None);
    assert!(
        code == 0 && out.contains("patching") && out.contains("active"),
        "{out}"
    );
    let (code, out, err) = cli(&cfg, &["maintenance", "end", &mid.to_string()], None);
    assert_eq!(code, 0, "{out}{err}");
    let (code, out, err) = cli(&cfg, &["report", "--days", "1"], None);
    assert!(
        code == 0 && out.contains("executions: ") && out.contains("succeeded"),
        "{out}{err}"
    );

    // Revocation: the agent is cut off and exits with code 3.
    let (s, _) = http.call(
        "POST",
        &format!("/servers/{sid}/revoke"),
        json!({"confirm": "local-1"}),
    );
    assert_eq!(s, 200);
    let end = Instant::now() + Duration::from_secs(60);
    let code = loop {
        if let Some(st) = ag.child.try_wait().unwrap() {
            break st.code();
        }
        assert!(Instant::now() < end, "the revoked agent kept running");
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(code, Some(3));
    let (code, out, _) = cli(&cfg, &["executions", "list", "--limit", "10"], None);
    assert_eq!(code, 0);
    assert!(out.matches("succeeded").count() >= 4, "{out}");

    // 4.0: the audit chain over the API, a backup taken while the server runs, a restore refused while it runs and
    // done once it is stopped; the restored copy serves the same state.
    let (code, out, err) = cli(&cfg, &["audit-verify"], None);
    assert!(code == 0 && out.contains("intact"), "{out}{err}");
    let admin_cmd = |args: &[&str]| {
        let o = Command::new(bin("opspilot-server"))
            .args(args)
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (
            o.status.code().unwrap_or(-1),
            text(&o.stdout),
            text(&o.stderr),
        )
    };
    let (data_s, bk, restored) = (
        data.to_str().unwrap(),
        tmp.path().join("backup"),
        tmp.path().join("restored"),
    );
    let (code, out, err) = admin_cmd(&[
        "backup",
        "--data-dir",
        data_s,
        "--out",
        bk.to_str().unwrap(),
    ]);
    assert!(code == 0 && out.contains("3 file(s)"), "{out}{err}");
    let (code, _, err) = admin_cmd(&[
        "restore",
        "--data-dir",
        data_s,
        "--from",
        bk.to_str().unwrap(),
    ]);
    assert!(code == 2 && err.contains("running"), "{err}");
    drop(srv2);
    let r = restored.to_str().unwrap();
    let (code, out, err) = admin_cmd(&["restore", "--data-dir", r, "--from", bk.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}{err}");
    let (code, out, err) = admin_cmd(&["verify-audit", "--data-dir", r]);
    assert!(code == 0 && out.contains("record(s)"), "{out}{err}");
    let port3 = free_port();
    let _srv3 = server(&restored, port3);
    let (code, out, err) = cli(
        &cfg,
        &[
            "--url",
            &format!("http://127.0.0.1:{port3}"),
            "servers",
            "list",
        ],
        None,
    );
    assert!(code == 0 && out.contains("local-1"), "{out}{err}");
}
