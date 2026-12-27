//! Executes an already verified job: the catalog validates parameters, the local policy authorizes and resolves
//! them, then the action runs. Processes are spawned from argv arrays — never through a shell — with a cleared
//! environment, no stdin, capped output and a hard timeout (ADR-006).

use opspilot_core::actions;
use opspilot_core::policy::{AgentPolicy, Resolved};
use opspilot_core::protocol::{Job, JobResult, MAX_OUTPUT_BYTES, ResultStatus, ServiceState};
use serde_json::{Value, json};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Manager {
    Systemd,
    Windows,
    None,
}

pub fn manager(policy: &AgentPolicy) -> Manager {
    match policy.file.services.manager.as_deref() {
        Some("systemd") => Manager::Systemd,
        Some("windows") => Manager::Windows,
        Some(_) => Manager::None,
        None if cfg!(windows) => Manager::Windows,
        None if std::path::Path::new("/run/systemd/system").exists() => Manager::Systemd,
        None => Manager::None,
    }
}

pub struct RunOut {
    pub exit: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub timed_out: bool,
}

/// Reads a stream to the end, keeping at most MAX_OUTPUT_BYTES (the rest is drained so the child never blocks).
type Captured = std::sync::Arc<std::sync::Mutex<(Vec<u8>, bool)>>;

/// Reads a pipe on a thread into a shared buffer (capped); the receiver signals end of file.
fn capture(mut r: impl Read + Send + 'static) -> (Captured, std::sync::mpsc::Receiver<()>) {
    let buf: Captured = Default::default();
    let (tx, rx) = std::sync::mpsc::channel();
    let shared = buf.clone();
    std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        while let Ok(n @ 1..) = r.read(&mut chunk) {
            let mut b = shared.lock().unwrap_or_else(|p| p.into_inner());
            let room = MAX_OUTPUT_BYTES.saturating_sub(b.0.len());
            b.0.extend_from_slice(&chunk[..n.min(room)]);
            b.1 |= n > room;
        }
        let _ = tx.send(());
    });
    (buf, rx)
}

/// How long to wait for the output pipes to close after the command ended. A process the command started in the
/// background (a daemon) can keep them open forever; the job must still finish.
const DRAIN: Duration = Duration::from_secs(5);

fn drained((buf, done): (Captured, std::sync::mpsc::Receiver<()>)) -> (String, bool, bool) {
    let open = done.recv_timeout(DRAIN).is_err();
    let b = buf.lock().unwrap_or_else(|p| p.into_inner());
    (String::from_utf8_lossy(&b.0).into_owned(), b.1, open)
}

/// Runs argv with a timeout. On Unix the child leads its own process group and the whole group is killed on timeout.
pub fn run_argv(argv: &[String], timeout: Duration) -> Result<RunOut, String> {
    let (prog, args) = argv.split_first().ok_or("empty command")?;
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for k in ["PATH", "SYSTEMROOT", "WINDIR", "COMSPEC"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    cmd.env("LANG", "C.UTF-8");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot start {prog}: {e}"))?;
    let out = capture(child.stdout.take().expect("piped"));
    let err = capture(child.stderr.take().expect("piped"));
    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if started.elapsed() >= timeout => {
                timed_out = true;
                #[cfg(unix)]
                {
                    let _ = Command::new("kill")
                        .args(["-KILL", "--", &format!("-{}", child.id())])
                        .status();
                }
                let _ = child.kill();
                break child.wait().ok();
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => return Err(format!("waiting for {prog}: {e}")),
        }
    };
    let (stdout, c1, open1) = drained(out);
    let (mut stderr, c2, open2) = drained(err);
    if open1 || open2 {
        stderr.push_str("\n[opspilot-agent: a process started by this command still holds its output open; output may be incomplete]\n");
    }
    Ok(RunOut {
        exit: status.and_then(|s| s.code()),
        stdout,
        stderr,
        truncated: c1 || c2 || open1 || open2,
        timed_out,
    })
}

fn sudo(policy: &AgentPolicy, mut argv: Vec<String>) -> Vec<String> {
    if policy.file.services.sudo {
        argv.splice(0..0, ["sudo".to_string(), "-n".to_string()]);
    }
    argv
}

/// The state of one service: active, inactive, failed, activating, deactivating or unknown.
pub fn service_state(m: Manager, unit: &str) -> String {
    let s = |v: Vec<&str>| v.into_iter().map(String::from).collect::<Vec<_>>();
    match m {
        Manager::Systemd => run_argv(
            &s(vec!["systemctl", "is-active", unit]),
            Duration::from_secs(10),
        )
        .ok()
        .and_then(|o| o.stdout.lines().next().map(str::trim).map(String::from))
        .filter(|st| !st.is_empty())
        .unwrap_or_else(|| "unknown".into()),
        Manager::Windows => run_argv(&s(vec!["sc.exe", "query", unit]), Duration::from_secs(10))
            .ok()
            .and_then(|o| {
                let line = o
                    .stdout
                    .lines()
                    .find(|l| l.trim_start().starts_with("STATE"))?
                    .to_string();
                Some(
                    if line.contains("RUNNING") {
                        "active"
                    } else if line.contains("STOPPED") {
                        "inactive"
                    } else if line.contains("START_PENDING") {
                        "activating"
                    } else if line.contains("STOP_PENDING") {
                        "deactivating"
                    } else {
                        "unknown"
                    }
                    .to_string(),
                )
            })
            .unwrap_or_else(|| "unknown".into()),
        Manager::None => "unknown".into(),
    }
}

/// States of the services the policy allows (sent with each heartbeat).
pub fn services(policy: &AgentPolicy) -> Vec<ServiceState> {
    let m = manager(policy);
    policy
        .file
        .services
        .allowed
        .iter()
        .take(50)
        .map(|u| ServiceState {
            unit: u.clone(),
            state: service_state(m, u),
        })
        .collect()
}

fn service_control(
    policy: &AgentPolicy,
    verb: &str,
    unit: &str,
    timeout: Duration,
) -> Result<RunOut, String> {
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match manager(policy) {
        Manager::Systemd => run_argv(&sudo(policy, v(&["systemctl", verb, unit])), timeout),
        Manager::Windows => {
            if verb == "restart" {
                // `net stop` fails when the service is already stopped; the start that follows decides the outcome.
                let _ = run_argv(&v(&["net", "stop", unit]), timeout)?;
                run_argv(&v(&["net", "start", unit]), timeout)
            } else {
                run_argv(&v(&["net", verb, unit]), timeout)
            }
        }
        Manager::None => Err("no service manager on this host (services.manager)".into()),
    }
}

/// The last `lines` lines of a file, reading at most the last 4 MiB.
pub fn tail_file(path: &str, lines: usize) -> Result<(String, bool), String> {
    use std::io::{Seek, SeekFrom};
    let mut f =
        std::fs::File::open(path).map_err(|e| format!("cannot open the log source: {e}"))?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let window = 4 * 1024 * 1024u64;
    let start = len.saturating_sub(window);
    f.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(window)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let all: Vec<&str> = text.lines().collect();
    // When the window starts mid-file, its first line is partial and dropped.
    let all = if start > 0 && all.len() > 1 {
        &all[1..]
    } else {
        &all[..]
    };
    let picked = &all[all.len().saturating_sub(lines)..];
    let mut out = picked.join("\n");
    let mut cut = false;
    if out.len() > MAX_OUTPUT_BYTES {
        let mut from = out.len() - MAX_OUTPUT_BYTES;
        while !out.is_char_boundary(from) {
            from += 1;
        }
        out = out[from..].to_string();
        cut = true;
    }
    Ok((out, cut))
}

fn net_check(job: &Job) -> Result<Value, String> {
    use std::net::ToSocketAddrs;
    let p = &job.params;
    let started = Instant::now();
    if job.action == "check.tcp" {
        let host = p["host"].as_str().unwrap_or("");
        let port = p["port"].as_i64().unwrap_or(0) as u16;
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {host}: {e}"))?
            .next()
            .ok_or("no address")?;
        if opspilot_core::net::forbidden_addr(addr.ip()) {
            return Err("cloud metadata addresses are refused".into());
        }
        std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(10))
            .map_err(|e| format!("connect {addr}: {e}"))?;
        return Ok(
            json!({ "ok": true, "latency_ms": started.elapsed().as_millis() as u64, "address": addr.to_string() }),
        );
    }
    let url = p["url"].as_str().unwrap_or("");
    let agent = opspilot_core::net::check_client(
        Duration::from_secs(15),
        &format!("opspilot-agent/{}", opspilot_core::VERSION),
    );
    let res = agent.get(url).call().map_err(|e| e.to_string())?;
    let code = res.status().as_u16() as i64;
    let ok = match p.get("expect_status").and_then(Value::as_i64) {
        Some(e) => code == e,
        None => (200..400).contains(&code),
    };
    Ok(json!({ "ok": ok, "status": code, "latency_ms": started.elapsed().as_millis() as u64 }))
}

fn system_info() -> Value {
    use sysinfo::{Disks, System};
    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_cpu_all();
    let h = crate::collect::host_info();
    json!({
        "hostname": h.hostname, "os": h.os, "kernel": h.kernel, "arch": h.arch, "agent_version": h.agent_version,
        "cpu": { "logical": sys.cpus().len(), "physical": System::physical_core_count(), "brand": sys.cpus().first().map(|c| c.brand().to_string()) },
        "memory": { "total": sys.total_memory(), "used": sys.used_memory(), "swap_total": sys.total_swap(), "swap_used": sys.used_swap() },
        "uptime_secs": System::uptime(),
        "disks": Disks::new_with_refreshed_list().iter().map(|d| json!({
            "mount": d.mount_point().to_string_lossy(), "fs": d.file_system().to_string_lossy(),
            "total": d.total_space(), "available": d.available_space() })).collect::<Vec<_>>(),
    })
}

fn process_list(job: &Job) -> Value {
    use sysinfo::{ProcessesToUpdate, System};
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    std::thread::sleep(Duration::from_millis(400));
    sys.refresh_processes(ProcessesToUpdate::All, true);
    sys.refresh_memory();
    let by_mem = job.params.get("sort").and_then(Value::as_str) == Some("memory");
    let limit = job
        .params
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(25) as usize;
    let mut ps: Vec<_> = sys.processes().values().collect();
    if by_mem {
        ps.sort_by_key(|p| std::cmp::Reverse(p.memory()));
    } else {
        ps.sort_by(|a, b| b.cpu_usage().total_cmp(&a.cpu_usage()));
    }
    json!({
        "total": sys.processes().len(), "memory_total": sys.total_memory(),
        "processes": ps.into_iter().take(limit).map(|p| json!({
            "pid": p.pid().as_u32(), "name": p.name().to_string_lossy(), "cpu_pct": p.cpu_usage(), "memory": p.memory() })).collect::<Vec<_>>(),
    })
}

/// Executes a job whose signature, addressee, expiry and uniqueness were already checked.
pub fn execute(policy: &AgentPolicy, job: &Job) -> JobResult {
    let started_at = crate::now();
    let mut r = JobResult {
        job_id: job.id.clone(),
        status: ResultStatus::Succeeded,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        data: Value::Null,
        error: None,
        started_at,
        finished_at: started_at,
        truncated: false,
    };
    let reject = |mut r: JobResult, why: String| {
        r.status = ResultStatus::Rejected;
        r.error = Some(why);
        r.finished_at = crate::now();
        r
    };
    let (action, params) = match actions::validate(&job.action, &Value::Object(job.params.clone()))
    {
        Ok(x) => x,
        Err(e) => return reject(r, format!("invalid request: {e}")),
    };
    let resolved = match policy.authorize(action, &params) {
        Ok(x) => x,
        Err(e) => return reject(r, format!("refused by this host's policy: {e}")),
    };
    // The signed job carries a timeout; a host-defined command's own limit wins when it is shorter.
    let host_limit = match &resolved {
        Resolved::Command { timeout_secs, .. } => *timeout_secs,
        _ => 600,
    };
    let timeout = Duration::from_secs(job.timeout_secs.min(host_limit).clamp(1, 600));
    let ran = |r: &mut JobResult, out: Result<RunOut, String>| match out {
        Ok(o) => {
            r.exit_code = o.exit;
            r.stdout = o.stdout;
            r.stderr = o.stderr;
            r.truncated = o.truncated;
            if o.timed_out {
                r.status = ResultStatus::TimedOut;
                r.error = Some(format!("killed after {} s", timeout.as_secs()));
            } else if o.exit != Some(0) {
                r.status = ResultStatus::Failed;
                r.error = Some(format!(
                    "exited with {}",
                    o.exit.map_or("a signal".into(), |c| c.to_string())
                ));
            }
        }
        Err(e) => {
            r.status = ResultStatus::Failed;
            r.error = Some(e);
        }
    };
    match (action.name, resolved) {
        ("system.info", _) => r.data = system_info(),
        ("process.list", _) => r.data = process_list(job),
        ("service.status", Resolved::Service { unit }) => {
            r.data = json!({ "unit": unit, "state": service_state(manager(policy), &unit) });
        }
        (name, Resolved::Service { unit }) => {
            let verb = name.trim_start_matches("service.");
            ran(&mut r, service_control(policy, verb, &unit, timeout));
            r.data = json!({ "unit": unit, "state_after": service_state(manager(policy), &unit) });
        }
        (_, Resolved::LogFile { path, lines }) => match tail_file(&path, lines) {
            Ok((text, cut)) => {
                r.stdout = text;
                r.truncated = cut;
            }
            Err(e) => {
                r.status = ResultStatus::Failed;
                r.error = Some(e);
            }
        },
        (_, Resolved::Journald { unit, lines }) => {
            let argv = [
                "journalctl",
                "-u",
                &unit,
                "-n",
                &lines.to_string(),
                "--no-pager",
                "-o",
                "short-iso",
            ];
            ran(&mut r, run_argv(&argv.map(String::from), timeout));
        }
        (_, Resolved::Command { argv, .. }) => ran(&mut r, run_argv(&argv, timeout)),
        ("check.http" | "check.tcp", _) => match net_check(job) {
            Ok(d) => {
                if d["ok"] != true {
                    r.status = ResultStatus::Failed;
                    r.error = Some(format!("unexpected status {}", d["status"]));
                }
                r.data = d;
            }
            Err(e) => {
                r.status = ResultStatus::Failed;
                r.error = Some(e);
            }
        },
        (other, _) => return reject(r, format!("this agent cannot execute {other}")),
    }
    r.finished_at = crate::now();
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn job(action: &str, params: Value) -> Job {
        Job {
            id: "job_t".into(),
            agent_id: "a".into(),
            action: action.into(),
            params: params.as_object().cloned().unwrap_or_default(),
            issued_at: 0,
            expires_at: i64::MAX,
            timeout_secs: 5,
        }
    }

    fn cargo() -> String {
        std::env::var("CARGO").unwrap_or_else(|_| "cargo".into())
    }

    #[test]
    fn commands_run_without_a_shell_and_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("pwned");
        // A value that would run a second command if a shell were involved is passed as one literal argument.
        // `git rev-parse --sq-quote` prints its argument back: a value that would start a second command under a shell
        // arrives as one literal argument.
        let policy = AgentPolicy::parse(
            "[execution]\nallow = [\"observe\", \"operate\"]\n[[commands]]\nname = \"quote\"\nargv = [\"git\", \"rev-parse\", \"--sq-quote\", \"{x}\"]\n[commands.args]\nx = \".*\"\n",
        )
        .unwrap();
        let evil = format!("x; touch {} && echo $(id)", marker.display());
        let r = execute(
            &policy,
            &job("command.run", json!({"name": "quote", "args": {"x": evil}})),
        );
        assert!(!marker.exists(), "no shell interpreted the argument");
        assert_eq!(r.status, ResultStatus::Succeeded, "{r:?}");
        assert!(
            r.stdout.contains("$(id)") && r.stdout.contains("; touch"),
            "{r:?}"
        );
        let ok = execute(&AgentPolicy::parse(&format!(
            "[execution]\nallow = [\"observe\", \"operate\"]\n[[commands]]\nname = \"version\"\nargv = [{:?}, \"--version\"]\n", cargo())).unwrap(),
            &job("command.run", json!({"name": "version"})));
        assert_eq!(ok.status, ResultStatus::Succeeded, "{ok:?}");
        assert!(ok.stdout.starts_with("cargo "));
    }

    #[test]
    fn timeouts_kill_the_process() {
        let argv: Vec<String> = if cfg!(windows) {
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Start-Sleep -Seconds 30",
            ]
            .map(String::from)
            .to_vec()
        } else {
            ["sleep", "30"].map(String::from).to_vec()
        };
        let t = Instant::now();
        let o = run_argv(&argv, Duration::from_secs(1)).unwrap();
        assert!(o.timed_out && t.elapsed() < Duration::from_secs(10));
    }

    /// A command that leaves a background process holding its output still finishes (it used to hang forever).
    #[cfg(unix)]
    #[test]
    fn a_daemon_holding_the_output_does_not_hang_the_job() {
        let argv = ["sh", "-c", "sleep 60 & echo started"].map(String::from);
        let t = Instant::now();
        let o = run_argv(&argv, Duration::from_secs(30)).unwrap();
        assert!(t.elapsed() < Duration::from_secs(15), "{:?}", t.elapsed());
        assert_eq!(o.exit, Some(0));
        assert!(o.stdout.starts_with("started") && o.truncated && o.stderr.contains("still holds"));
    }

    #[test]
    fn output_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.log");
        let line = "x".repeat(99) + "\n";
        std::fs::write(&big, line.repeat(5000)).unwrap();
        let (text, cut) = tail_file(big.to_str().unwrap(), 2000).unwrap();
        assert!(cut && text.len() <= MAX_OUTPUT_BYTES);
        let (text, cut) = tail_file(big.to_str().unwrap(), 3).unwrap();
        assert!(!cut && text.lines().count() == 3);
        assert!(tail_file(dir.path().join("missing").to_str().unwrap(), 3).is_err());
    }

    #[test]
    fn policy_refusals_are_rejections_and_nothing_runs() {
        let p = AgentPolicy::parse("").unwrap();
        let r = execute(&p, &job("service.restart", json!({"unit": "nginx"})));
        assert_eq!(r.status, ResultStatus::Rejected);
        assert!(r.error.unwrap().contains("does not allow disruptive"));
        let r = execute(&p, &job("shell.exec", json!({"cmd": "id"})));
        assert_eq!(r.status, ResultStatus::Rejected);
        let r = execute(&p, &job("system.info", json!(null)));
        assert_eq!(r.status, ResultStatus::Succeeded);
        assert!(r.data["memory"]["total"].as_u64().unwrap() > 0);
    }

    #[test]
    fn logs_come_only_from_named_sources() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("app.log");
        std::fs::write(&f, "one\ntwo\nthree\n").unwrap();
        let p = AgentPolicy::parse(&format!(
            "[[logs]]\nname = \"app\"\nfile = {:?}\n",
            f.to_str().unwrap()
        ))
        .unwrap();
        let r = execute(&p, &job("logs.tail", json!({"source": "app", "lines": 2})));
        assert_eq!(r.stdout, "two\nthree");
        let r = execute(&p, &job("logs.tail", json!({"source": "passwd"})));
        assert_eq!(r.status, ResultStatus::Rejected);
    }
}
