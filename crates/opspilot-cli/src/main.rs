//! `opspilot`: the command-line interface to an OpsPilot control plane (docs/cli.md). It uses the same HTTP API as
//! the dashboard, authenticated with a personal API token.
//!
//! Exit codes: 0 success; 1 the operation ran and did not succeed (failed, rejected, timed out, lost, check down);
//! 2 usage or validation error; 3 authentication or permission error; 4 the server could not be reached or failed.

use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value, json};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "opspilot",
    version,
    about = "OpsPilot command-line interface",
    propagate_version = true
)]
struct Cli {
    #[command(flatten)]
    g: Global,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Args)]
struct Global {
    /// Control plane URL (default: from `opspilot login`).
    #[arg(long, env = "OPSPILOT_URL", global = true)]
    url: Option<String>,
    /// API token (default: from `opspilot login`).
    #[arg(long, env = "OPSPILOT_TOKEN", global = true, hide_env_values = true)]
    token: Option<String>,
    /// Print JSON instead of tables.
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sign in and store an API token for this machine.
    Login {
        #[arg(long)]
        username: String,
        /// Read the password from stdin (for scripts) instead of prompting.
        #[arg(long)]
        password_stdin: bool,
        /// Token lifetime in days (1–365).
        #[arg(long, default_value_t = 90)]
        days: u32,
    },
    /// Delete the stored API token on the server and on this machine.
    Logout,
    /// Infrastructure health at a glance: servers needing attention, failing checks, running and failed operations.
    Status,
    /// Servers and their agents.
    #[command(subcommand)]
    Servers(ServersCmd),
    /// The action catalog.
    Actions,
    /// Run an action on a server and wait for its result.
    Exec(ExecArgs),
    /// Execution history.
    #[command(subcommand)]
    Executions(ExecutionsCmd),
    /// HTTP and TCP checks.
    #[command(subcommand)]
    Checks(ChecksCmd),
    /// Show the stored configuration.
    Config,
}

#[derive(Subcommand)]
enum ServersCmd {
    /// List servers with agent status.
    List,
    /// Details of one server (name or id).
    Show { server: String },
    /// Register a server (admin).
    Add {
        name: String,
        #[arg(long)]
        description: Option<String>,
        /// key=value, repeatable.
        #[arg(long = "label")]
        labels: Vec<String>,
    },
    /// Create a one-time enrollment token and print the agent command (admin).
    Enroll { server: String },
    /// Revoke the server's agent immediately (admin).
    Revoke {
        server: String,
        /// Type the server name to confirm.
        #[arg(long)]
        confirm: String,
    },
}

#[derive(Args)]
struct ExecArgs {
    /// Server name or id.
    server: String,
    /// Action name, for example service.restart (see `opspilot actions`).
    action: String,
    /// Parameters as key=value; command arguments as args.<name>=value.
    params: Vec<String>,
    /// Why (recorded in history and audit).
    #[arg(long)]
    reason: Option<String>,
    /// For disruptive actions: the server name, typed again.
    #[arg(long)]
    confirm: Option<String>,
    /// Queue and return without waiting for the result.
    #[arg(long)]
    no_wait: bool,
}

#[derive(Subcommand)]
enum ExecutionsCmd {
    /// Recent executions.
    List {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// One execution with its output.
    Show { id: i64 },
    /// Cancel a queued execution.
    Cancel { id: i64 },
}

#[derive(Subcommand)]
enum ChecksCmd {
    List,
    /// Add a check: --http URL or --tcp host:port.
    Add {
        name: String,
        #[arg(long, conflicts_with = "tcp", required_unless_present = "tcp")]
        http: Option<String>,
        #[arg(long)]
        tcp: Option<String>,
        #[arg(long, default_value_t = 60)]
        interval: u32,
    },
}

/// A failure with its exit code.
struct Fail(u8, String);

type R<T> = Result<T, Fail>;

fn usage(m: impl Into<String>) -> Fail {
    Fail(2, m.into())
}

fn config_path() -> PathBuf {
    if let Some(p) = std::env::var_os("OPSPILOT_CONFIG") {
        return PathBuf::from(p);
    }
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    };
    base.unwrap_or_else(|| PathBuf::from("."))
        .join("opspilot")
        .join("config.json")
}

fn load_config() -> Map<String, Value> {
    std::fs::read(config_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_config(c: &Map<String, Value>) -> R<()> {
    let p = config_path();
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)
            .map_err(|e| Fail(4, format!("cannot create {}: {e}", d.display())))?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    use std::io::Write;
    o.open(&p)
        .and_then(|mut f| {
            f.write_all(
                serde_json::to_string_pretty(c)
                    .expect("serializes")
                    .as_bytes(),
            )
        })
        .map_err(|e| Fail(4, format!("cannot write {}: {e}", p.display())))
}

struct Api {
    base: String,
    token: Option<String>,
    http: ureq::Agent,
}

impl Api {
    fn new(g: &Global) -> R<Api> {
        let cfg = load_config();
        let base = g
            .url
            .clone()
            .or_else(|| cfg.get("url").and_then(Value::as_str).map(String::from))
            .ok_or_else(|| {
                usage("no control plane URL: run `opspilot login --url …` or set OPSPILOT_URL")
            })?;
        let token = g
            .token
            .clone()
            .or_else(|| cfg.get("token").and_then(Value::as_str).map(String::from));
        Ok(Api {
            base: base.trim_end_matches('/').to_string(),
            token,
            http: ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .http_status_as_error(false)
                .user_agent(format!("opspilot-cli/{}", opspilot_core::VERSION))
                .build()
                .new_agent(),
        })
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> R<Value> {
        let mut req = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}/api/v1{path}", self.base))
            .header("content-type", "application/json");
        if let Some(t) = &self.token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let body = body.map(Value::to_string).unwrap_or_default();
        let mut res = self
            .http
            .run(req.body(body).map_err(|e| usage(e.to_string()))?)
            .map_err(|e| Fail(4, format!("cannot reach {}: {e}", self.base)))?;
        let status = res.status().as_u16();
        let text = res.body_mut().read_to_string().unwrap_or_default();
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if (200..300).contains(&status) {
            return Ok(v);
        }
        let msg = v["error"]["message"]
            .as_str()
            .map_or_else(|| format!("HTTP {status}"), String::from);
        let code = match status {
            401 | 403 => 3,
            400 | 404 | 409 | 422 | 423 | 428 => 2,
            _ => 4,
        };
        Err(Fail(code, msg))
    }
    fn get(&self, p: &str) -> R<Value> {
        self.call("GET", p, None)
    }
    fn post(&self, p: &str, b: Value) -> R<Value> {
        self.call("POST", p, Some(&b))
    }

    /// A server id from a name or id.
    fn server_id(&self, s: &str) -> R<i64> {
        if let Ok(id) = s.parse() {
            return Ok(id);
        }
        let all = self.get("/servers")?;
        all["items"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|x| {
                x["name"]
                    .as_str()
                    .is_some_and(|n| n.eq_ignore_ascii_case(s))
            })
            .and_then(|x| x["id"].as_i64())
            .ok_or_else(|| usage(format!("no server named {s:?}")))
    }
}

fn s(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(x) => x.clone(),
        other => other.to_string(),
    }
}

/// Prints rows as aligned columns.
fn table(head: &[&str], rows: Vec<Vec<String>>) {
    let mut w: Vec<usize> = head.iter().map(|h| h.len()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let line = |cells: Vec<String>| {
        let parts: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<width$}", width = w[i]))
            .collect();
        println!("{}", parts.join("  ").trim_end());
    };
    line(head.iter().map(|h| h.to_uppercase()).collect());
    for r in rows {
        line(r);
    }
}

fn pct(used: &Value, total: &Value) -> String {
    match (used.as_f64(), total.as_f64()) {
        (Some(u), Some(t)) if t > 0.0 => format!("{:.0}%", 100.0 * u / t),
        _ => "-".into(),
    }
}

/// key=value pairs into a parameter object, typed by the action's schema.
pub fn parse_params(action: &str, pairs: &[String]) -> Result<Value, String> {
    let spec = opspilot_core::actions::find(action)
        .ok_or_else(|| format!("unknown action {action:?} (see `opspilot actions`)"))?;
    let mut m = Map::new();
    let mut args = Map::new();
    for p in pairs {
        let (k, v) = p
            .split_once('=')
            .ok_or_else(|| format!("{p:?} is not key=value"))?;
        if let Some(a) = k.strip_prefix("args.") {
            args.insert(a.into(), json!(v));
            continue;
        }
        let kind = spec.params.iter().find(|x| x.name == k).map(|x| x.kind);
        let val = match kind {
            Some(opspilot_core::actions::Kind::Int { .. }) => json!(
                v.parse::<i64>()
                    .map_err(|_| format!("{k} must be an integer"))?
            ),
            _ => json!(v),
        };
        m.insert(k.into(), val);
    }
    if !args.is_empty() {
        m.insert("args".into(), Value::Object(args));
    }
    let v = Value::Object(m);
    opspilot_core::actions::validate(action, &v)?;
    Ok(v)
}

const DONE: &[&str] = &[
    "succeeded",
    "failed",
    "rejected",
    "timed_out",
    "lost",
    "cancelled",
    "expired",
];

fn print_execution(e: &Value) {
    println!(
        "#{} {} on {} — {}",
        s(&e["id"]),
        s(&e["summary"]),
        s(&e["server"]["name"]),
        s(&e["status"])
    );
    println!(
        "  requested by {} at {}; {}",
        s(&e["requested_by"]),
        s(&e["created_at"]),
        s(&e["decision"])
    );
    if let Some(ms) = e["duration_ms"].as_i64() {
        println!(
            "  took {:.1} s, exit code {}",
            ms as f64 / 1000.0,
            s(&e["exit_code"])
        );
    }
    if let Some(err) = e["error"].as_str() {
        println!("  error: {err}");
    }
    if !e["data"].is_null() {
        println!(
            "{}",
            serde_json::to_string_pretty(&e["data"]).unwrap_or_default()
        );
    }
    for (k, label) in [("stdout", "stdout"), ("stderr", "stderr")] {
        if let Some(t) = e[k].as_str().filter(|t| !t.is_empty()) {
            println!("--- {label} ---\n{}", t.trim_end());
        }
    }
    if e["truncated"] == true {
        println!("(output truncated)");
    }
}

fn run(cli: Cli) -> R<()> {
    let g = &cli.g;
    let out = |v: &Value| println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
    match cli.command {
        Cmd::Login {
            username,
            password_stdin,
            days,
        } => {
            let mut api = Api::new(g)?;
            api.token = None;
            let password = if password_stdin {
                let mut l = String::new();
                std::io::stdin()
                    .read_line(&mut l)
                    .map_err(|e| usage(e.to_string()))?;
                l.trim_end_matches(['\r', '\n']).to_string()
            } else {
                rpassword::prompt_password(format!("password for {username}: "))
                    .map_err(|e| usage(e.to_string()))?
            };
            // Sign in with a session, mint a token, sign out.
            let mut res = api
                .http
                .post(format!("{}/api/v1/auth/login", api.base))
                .send_json(json!({ "username": username, "password": password }))
                .map_err(|e| Fail(4, format!("cannot reach {}: {e}", api.base)))?;
            let status = res.status().as_u16();
            let cookie = res
                .headers()
                .get("set-cookie")
                .and_then(|v| v.to_str().ok())
                .map(|c| c.split(';').next().unwrap_or("").to_string());
            let me: Value = res.body_mut().read_json().unwrap_or(Value::Null);
            if status != 200 {
                return Err(Fail(
                    3,
                    me["error"]["message"]
                        .as_str()
                        .unwrap_or("sign-in failed")
                        .to_string(),
                ));
            }
            let (cookie, csrf) = (
                cookie.unwrap_or_default(),
                me["csrf_token"].as_str().unwrap_or("").to_string(),
            );
            let host = std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| "cli".into());
            let mut res = api
                .http
                .post(format!("{}/api/v1/tokens", api.base))
                .header("cookie", &cookie)
                .header("x-csrf-token", &csrf)
                .send_json(json!({ "name": format!("cli@{host}").chars().take(64).collect::<String>(), "expires_in_days": days }))
                .map_err(|e| Fail(4, e.to_string()))?;
            let t: Value = res.body_mut().read_json().unwrap_or(Value::Null);
            let _ = api
                .http
                .post(format!("{}/api/v1/auth/logout", api.base))
                .header("cookie", &cookie)
                .header("x-csrf-token", &csrf)
                .send_empty();
            let token = t["token"].as_str().ok_or_else(|| {
                Fail(
                    3,
                    t["error"]["message"]
                        .as_str()
                        .unwrap_or("cannot create a token")
                        .to_string(),
                )
            })?;
            let mut cfg = load_config();
            cfg.insert("url".into(), json!(api.base));
            cfg.insert("token".into(), json!(token));
            cfg.insert("token_id".into(), t["id"].clone());
            save_config(&cfg)?;
            println!(
                "signed in as {username}; token stored in {} (expires {})",
                config_path().display(),
                s(&t["expires_at"])
            );
        }
        Cmd::Logout => {
            let mut cfg = load_config();
            if let (Ok(api), Some(id)) = (Api::new(g), cfg.get("token_id").and_then(Value::as_i64))
            {
                let _ = api.call("DELETE", &format!("/tokens/{id}"), None);
            }
            cfg.remove("token");
            cfg.remove("token_id");
            save_config(&cfg)?;
            println!("signed out");
        }
        Cmd::Config => {
            let mut cfg = load_config();
            if cfg.contains_key("token") {
                cfg.insert("token".into(), json!("(stored)"));
            }
            println!(
                "{}\n{}",
                config_path().display(),
                serde_json::to_string_pretty(&cfg).unwrap_or_default()
            );
        }
        Cmd::Status => {
            let api = Api::new(g)?;
            let o = api.get("/overview")?;
            if g.json {
                out(&o);
            } else {
                if let Some(stop) = o["emergency_stop"].as_str() {
                    println!("EMERGENCY STOP is on: {stop}");
                }
                let servers: Vec<String> = o["servers"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(k, v)| format!("{v} {k}"))
                    .collect();
                println!(
                    "servers: {}",
                    if servers.is_empty() {
                        "none".into()
                    } else {
                        servers.join(", ")
                    }
                );
                println!(
                    "checks: {} up, {} down, {} unknown",
                    s(&o["checks"]["up"]),
                    s(&o["checks"]["down"]),
                    s(&o["checks"]["unknown"])
                );
                for a in o["attention"].as_array().into_iter().flatten() {
                    println!(
                        "  ! {}: {}",
                        s(&a["server"]["name"]),
                        a["reasons"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(s)
                            .collect::<Vec<_>>()
                            .join("; ")
                    );
                }
                for c in o["checks"]["failing"].as_array().into_iter().flatten() {
                    println!(
                        "  ! check {} ({}) down since {}: {}",
                        s(&c["name"]),
                        s(&c["target"]),
                        s(&c["since"]),
                        s(&c["error"])
                    );
                }
                println!(
                    "executions (24 h): {} total, {} succeeded; {} active",
                    s(&o["executions"]["last_24h"]["total"]),
                    s(&o["executions"]["last_24h"]["succeeded"]),
                    o["executions"]["active"].as_array().map_or(0, Vec::len)
                );
                for e in o["executions"]["recent_failures"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    println!(
                        "  x #{} {} on {}: {} {}",
                        s(&e["id"]),
                        s(&e["summary"]),
                        s(&e["server"]),
                        s(&e["status"]),
                        s(&e["error"])
                    );
                }
                let unhealthy = o["checks"]["down"].as_i64().unwrap_or(0) > 0
                    || !o["attention"].as_array().is_none_or(Vec::is_empty);
                if unhealthy {
                    return Err(Fail(1, "infrastructure needs attention".into()));
                }
            }
        }
        Cmd::Servers(c) => {
            let api = Api::new(g)?;
            match c {
                ServersCmd::List => {
                    let v = api.get("/servers")?;
                    if g.json {
                        out(&v);
                        return Ok(());
                    }
                    let rows = v["items"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|x| {
                            vec![
                                s(&x["id"]),
                                s(&x["name"]),
                                s(&x["agent"]["status"]),
                                s(&x["agent"]["hostname"]),
                                x["metrics"]["cpu_pct"]
                                    .as_f64()
                                    .map_or("-".into(), |c| format!("{c:.0}%")),
                                pct(&x["metrics"]["mem_used"], &x["metrics"]["mem_total"]),
                                s(&x["agent"]["version"]),
                            ]
                        })
                        .collect();
                    table(
                        &["id", "name", "agent", "host", "cpu", "mem", "version"],
                        rows,
                    );
                }
                ServersCmd::Show { server } => {
                    let v = api.get(&format!("/servers/{}", api.server_id(&server)?))?;
                    out(&v);
                }
                ServersCmd::Add {
                    name,
                    description,
                    labels,
                } => {
                    let mut l = Map::new();
                    for kv in labels {
                        let (k, v) = kv
                            .split_once('=')
                            .ok_or_else(|| usage(format!("label {kv:?} is not key=value")))?;
                        l.insert(k.into(), json!(v));
                    }
                    let v = api.post(
                        "/servers",
                        json!({ "name": name, "description": description, "labels": l }),
                    )?;
                    if g.json {
                        out(&v)
                    } else {
                        println!(
                            "server {} created (id {}); enroll its agent: opspilot servers enroll {}",
                            s(&v["name"]),
                            s(&v["id"]),
                            s(&v["name"])
                        )
                    }
                }
                ServersCmd::Enroll { server } => {
                    let v = api.post(
                        &format!("/servers/{}/enrollment", api.server_id(&server)?),
                        json!({}),
                    )?;
                    if g.json {
                        out(&v)
                    } else {
                        println!(
                            "one-time token, valid until {}:\n\n  {}\n",
                            s(&v["expires_at"]),
                            s(&v["command"])
                        )
                    }
                }
                ServersCmd::Revoke { server, confirm } => {
                    let v = api.post(
                        &format!("/servers/{}/revoke", api.server_id(&server)?),
                        json!({ "confirm": confirm }),
                    )?;
                    if g.json {
                        out(&v)
                    } else {
                        println!("agent of {} revoked", s(&v["name"]))
                    }
                }
            }
        }
        Cmd::Actions => {
            let v = Api::new(g)?.get("/actions")?;
            if g.json {
                out(&v);
                return Ok(());
            }
            let rows = v["items"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|a| {
                    vec![
                        s(&a["name"]),
                        s(&a["class"]),
                        a["params"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .map(|p| {
                                format!(
                                    "{}{}",
                                    s(&p["name"]),
                                    if p["required"] == true { "" } else { "?" }
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(" "),
                        s(&a["summary"]),
                    ]
                })
                .collect();
            table(&["action", "class", "params", "summary"], rows);
        }
        Cmd::Exec(e) => {
            let params = parse_params(&e.action, &e.params).map_err(usage)?;
            let api = Api::new(g)?;
            let id = api.server_id(&e.server)?;
            let v = api.post("/executions", json!({ "server_id": id, "action": e.action, "params": params, "reason": e.reason, "confirm": e.confirm }))?;
            let eid = v["id"].as_i64().unwrap_or(0);
            if e.no_wait {
                if g.json {
                    out(&v)
                } else {
                    println!("queued as #{eid}")
                }
                return Ok(());
            }
            eprintln!("queued as #{eid}; waiting for the agent…");
            let mut cur = v;
            while !DONE.contains(&cur["status"].as_str().unwrap_or("")) {
                std::thread::sleep(Duration::from_millis(700));
                cur = api.get(&format!("/executions/{eid}"))?;
            }
            if g.json {
                out(&cur)
            } else {
                print_execution(&cur)
            }
            if cur["status"] != "succeeded" {
                return Err(Fail(1, format!("execution #{eid} {}", s(&cur["status"]))));
            }
        }
        Cmd::Executions(c) => {
            let api = Api::new(g)?;
            match c {
                ExecutionsCmd::List {
                    server,
                    status,
                    limit,
                } => {
                    let mut q = format!("/executions?limit={limit}");
                    if let Some(sv) = server {
                        q.push_str(&format!("&server_id={}", api.server_id(&sv)?));
                    }
                    if let Some(st) = status {
                        q.push_str(&format!("&status={st}"));
                    }
                    let v = api.get(&q)?;
                    if g.json {
                        out(&v);
                        return Ok(());
                    }
                    let rows = v["items"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|x| {
                            vec![
                                s(&x["id"]),
                                s(&x["created_at"]),
                                s(&x["server"]["name"]),
                                s(&x["summary"]),
                                s(&x["status"]),
                                s(&x["requested_by"]),
                            ]
                        })
                        .collect();
                    table(&["id", "created", "server", "action", "status", "by"], rows);
                }
                ExecutionsCmd::Show { id } => {
                    let v = api.get(&format!("/executions/{id}"))?;
                    if g.json { out(&v) } else { print_execution(&v) }
                }
                ExecutionsCmd::Cancel { id } => {
                    let v = api.post(&format!("/executions/{id}/cancel"), json!({}))?;
                    if g.json {
                        out(&v)
                    } else {
                        println!("#{id} cancelled")
                    }
                }
            }
        }
        Cmd::Checks(c) => {
            let api = Api::new(g)?;
            match c {
                ChecksCmd::List => {
                    let v = api.get("/checks")?;
                    if g.json {
                        out(&v);
                        return Ok(());
                    }
                    let rows = v["items"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|x| {
                            vec![
                                s(&x["id"]),
                                s(&x["name"]),
                                s(&x["kind"]),
                                s(&x["target"]),
                                s(&x["status"]),
                                x["last_latency_ms"]
                                    .as_i64()
                                    .map_or("-".into(), |l| format!("{l} ms")),
                                s(&x["last_error"]),
                            ]
                        })
                        .collect();
                    table(
                        &["id", "name", "kind", "target", "status", "latency", "error"],
                        rows,
                    );
                }
                ChecksCmd::Add {
                    name,
                    http,
                    tcp,
                    interval,
                } => {
                    let (kind, target) = match (http, tcp) {
                        (Some(u), _) => ("http", u),
                        (_, Some(t)) => ("tcp", t),
                        _ => return Err(usage("give --http URL or --tcp host:port")),
                    };
                    let v = api.post("/checks", json!({ "name": name, "kind": kind, "target": target, "interval_secs": interval }))?;
                    if g.json {
                        out(&v)
                    } else {
                        println!("check {} created", s(&v["name"]))
                    }
                }
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, m)) => {
            eprintln!("opspilot: {m}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_are_typed_by_the_catalog() {
        assert_eq!(
            parse_params("logs.tail", &["source=app".into(), "lines=50".into()]).unwrap(),
            json!({"source": "app", "lines": 50})
        );
        assert_eq!(
            parse_params(
                "command.run",
                &["name=vacuum".into(), "args.db=main".into()]
            )
            .unwrap(),
            json!({"name": "vacuum", "args": {"db": "main"}})
        );
        assert!(parse_params("logs.tail", &["source=app".into(), "lines=many".into()]).is_err());
        assert!(parse_params("service.restart", &["unit=a;b".into()]).is_err());
        assert!(parse_params("service.restart", &["unit".into()]).is_err());
        assert!(parse_params("nope", &[]).is_err());
    }

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
