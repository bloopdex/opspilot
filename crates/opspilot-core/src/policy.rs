//! The agent's local policy (`agent.toml`): the second, host-owned authorization step (threat model B4). The control
//! plane can never change it. It decides which action classes may run at all, which services may be controlled,
//! which log sources exist and which named commands exist (argv arrays with per-argument patterns).

use crate::actions::{Action, Class};
use crate::protocol::{Capabilities, CommandCap};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    #[serde(default)]
    pub execution: ExecutionSection,
    #[serde(default)]
    pub services: ServicesSection,
    #[serde(default)]
    pub network_checks: NetworkSection,
    #[serde(default)]
    pub logs: Vec<LogSource>,
    #[serde(default)]
    pub commands: Vec<CommandDef>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSection {
    /// false: only observe actions run (the local kill switch).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Allowed classes. The default is observe only; operate and disruptive must be listed explicitly.
    #[serde(default = "observe_only")]
    pub allow: Vec<Class>,
}

impl Default for ExecutionSection {
    fn default() -> Self {
        ExecutionSection {
            enabled: true,
            allow: observe_only(),
        }
    }
}

fn yes() -> bool {
    true
}
fn observe_only() -> Vec<Class> {
    vec![Class::Observe]
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ServicesSection {
    /// "systemd", "windows" or "none"; empty: detected from the operating system.
    #[serde(default)]
    pub manager: Option<String>,
    /// Prefix service control with `sudo -n` (the installer prints the matching sudoers lines).
    #[serde(default)]
    pub sudo: bool,
    /// Services the control plane may query and control. Anything else is refused.
    #[serde(default)]
    pub allowed: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    /// Allow check.http / check.tcp from this host (off by default: an agent inside a private network is a pivot).
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct LogSource {
    pub name: String,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub journald_unit: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct CommandDef {
    pub name: String,
    pub argv: Vec<String>,
    #[serde(default = "operate")]
    pub class: Class,
    #[serde(default = "thirty")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub description: Option<String>,
    /// Argument name → regular expression the whole value must match.
    #[serde(default)]
    pub args: BTreeMap<String, String>,
}

fn operate() -> Class {
    Class::Operate
}
fn thirty() -> u64 {
    30
}

/// Replaces each `{name}` in one left-to-right pass: a substituted value is never scanned again, so a value that
/// contains `{other}` stays literal.
fn substitute(template: &str, values: &BTreeMap<&str, &str>) -> String {
    let (mut out, mut rest) = (String::new(), template);
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after
            .find('}')
            .map(|j| &after[..j])
            .and_then(|n| values.get(n).map(|v| (n, v)))
        {
            Some((n, v)) => {
                out.push_str(v);
                rest = &after[n.len() + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A loaded, validated policy.
#[derive(Debug)]
pub struct AgentPolicy {
    pub file: PolicyFile,
    patterns: BTreeMap<(String, String), Regex>,
}

/// What an authorized request resolves to on this host.
#[derive(Debug, Clone, PartialEq)]
pub enum Resolved {
    /// Built-in action with no host-specific resolution.
    Builtin,
    Service {
        unit: String,
    },
    LogFile {
        path: String,
        lines: usize,
    },
    Journald {
        unit: String,
        lines: usize,
    },
    Command {
        argv: Vec<String>,
        timeout_secs: u64,
    },
}

fn valid_name(n: &str) -> bool {
    crate::actions::validate("logs.tail", &serde_json::json!({ "source": n })).is_ok()
}

impl AgentPolicy {
    pub fn parse(text: &str) -> Result<AgentPolicy, String> {
        let file: PolicyFile = toml::from_str(text).map_err(|e| format!("agent policy: {e}"))?;
        let mut patterns = BTreeMap::new();
        for u in &file.services.allowed {
            crate::actions::validate("service.status", &serde_json::json!({ "unit": u }))
                .map_err(|e| format!("agent policy: services.allowed: {e}"))?;
        }
        if let Some(m) = &file.services.manager
            && !["systemd", "windows", "none"].contains(&m.as_str())
        {
            return Err(format!(
                "agent policy: services.manager must be systemd, windows or none, not {m:?}"
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for l in &file.logs {
            if !valid_name(&l.name) || !seen.insert(("log", l.name.clone())) {
                return Err(format!(
                    "agent policy: log source name {:?} is invalid or repeated",
                    l.name
                ));
            }
            match (&l.file, &l.journald_unit) {
                (Some(f), None) if !f.is_empty() => {}
                (None, Some(u))
                    if crate::actions::validate(
                        "service.status",
                        &serde_json::json!({ "unit": u }),
                    )
                    .is_ok() => {}
                _ => {
                    return Err(format!(
                        "agent policy: log source {} needs exactly one of file or journald_unit (a valid unit name)",
                        l.name
                    ));
                }
            }
        }
        for c in &file.commands {
            if !valid_name(&c.name) || !seen.insert(("cmd", c.name.clone())) {
                return Err(format!(
                    "agent policy: command name {:?} is invalid or repeated",
                    c.name
                ));
            }
            if c.argv.is_empty() || c.argv[0].contains('{') {
                return Err(format!(
                    "agent policy: command {}: argv[0] must be a fixed program",
                    c.name
                ));
            }
            if !(1..=600).contains(&c.timeout_secs) {
                return Err(format!(
                    "agent policy: command {}: timeout_secs must be 1–600",
                    c.name
                ));
            }
            for (arg, pat) in &c.args {
                if !valid_name(arg) {
                    return Err(format!(
                        "agent policy: command {}: argument name {arg:?} is invalid",
                        c.name
                    ));
                }
                let re = Regex::new(&format!("^(?:{pat})$"))
                    .map_err(|e| format!("agent policy: command {} argument {arg}: {e}", c.name))?;
                patterns.insert((c.name.clone(), arg.clone()), re);
            }
            for a in &c.argv {
                for placeholder in placeholders(a) {
                    if !c.args.contains_key(placeholder) {
                        return Err(format!(
                            "agent policy: command {}: {{{placeholder}}} is not a declared argument",
                            c.name
                        ));
                    }
                }
            }
        }
        Ok(AgentPolicy { file, patterns })
    }

    fn class_allowed(&self, c: Class) -> Result<(), String> {
        if c != Class::Observe && !self.file.execution.enabled {
            return Err("execution is disabled on this host (execution.enabled = false)".into());
        }
        if !self.file.execution.allow.contains(&c) {
            return Err(format!(
                "this host does not allow {} actions (execution.allow)",
                c.as_str()
            ));
        }
        Ok(())
    }

    /// The class this host assigns to a request (command.run takes its command's class).
    pub fn class_of(&self, action: &Action, params: &Map<String, Value>) -> Class {
        if action.name == "command.run"
            && let Some(c) = params
                .get("name")
                .and_then(Value::as_str)
                .and_then(|n| self.file.commands.iter().find(|c| c.name == n))
        {
            return c.class;
        }
        action.class
    }

    /// The host's decision on an already schema-validated request.
    pub fn authorize(
        &self,
        action: &Action,
        params: &Map<String, Value>,
    ) -> Result<Resolved, String> {
        let s = |k: &str| {
            params
                .get(k)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let lines = params.get("lines").and_then(Value::as_i64).unwrap_or(200) as usize;
        self.class_allowed(self.class_of(action, params))?;
        match action.name {
            "system.info" | "process.list" => Ok(Resolved::Builtin),
            "service.status" | "service.start" | "service.stop" | "service.restart" => {
                let unit = s("unit");
                if !self.file.services.allowed.contains(&unit) {
                    return Err(format!(
                        "service {unit:?} is not in this host's services.allowed"
                    ));
                }
                Ok(Resolved::Service { unit })
            }
            "logs.tail" => {
                let name = s("source");
                let src = self
                    .file
                    .logs
                    .iter()
                    .find(|l| l.name == name)
                    .ok_or_else(|| format!("log source {name:?} is not defined on this host"))?;
                Ok(match (&src.file, &src.journald_unit) {
                    (Some(f), _) => Resolved::LogFile {
                        path: f.clone(),
                        lines,
                    },
                    (_, Some(u)) => Resolved::Journald {
                        unit: u.clone(),
                        lines,
                    },
                    _ => unreachable!("validated at load"),
                })
            }
            "command.run" => {
                let name = s("name");
                let c = self
                    .file
                    .commands
                    .iter()
                    .find(|c| c.name == name)
                    .ok_or_else(|| format!("command {name:?} is not defined on this host"))?;
                let empty = Map::new();
                let args = params
                    .get("args")
                    .and_then(Value::as_object)
                    .unwrap_or(&empty);
                for k in args.keys() {
                    if !c.args.contains_key(k) {
                        return Err(format!("command {name} has no argument {k:?}"));
                    }
                }
                let mut values = BTreeMap::new();
                for arg in c.args.keys() {
                    let v = args
                        .get(arg)
                        .and_then(Value::as_str)
                        .ok_or_else(|| format!("command {name} needs the argument {arg:?}"))?;
                    if !self.patterns[&(name.clone(), arg.clone())].is_match(v) {
                        return Err(format!(
                            "argument {arg} of command {name} does not match its pattern"
                        ));
                    }
                    values.insert(arg.as_str(), v);
                }
                let argv = c.argv.iter().map(|a| substitute(a, &values)).collect();
                Ok(Resolved::Command {
                    argv,
                    timeout_secs: c.timeout_secs,
                })
            }
            "check.http" | "check.tcp" => {
                if !self.file.network_checks.enabled {
                    return Err(
                        "network checks are disabled on this host (network_checks.enabled)".into(),
                    );
                }
                Ok(Resolved::Builtin)
            }
            other => Err(format!("this agent does not implement {other}")),
        }
    }

    /// What the agent advertises in its heartbeat; the dashboard offers only these.
    pub fn capabilities(&self) -> Capabilities {
        let allowed = |c: Class| self.class_allowed(c).is_ok();
        let actions = crate::actions::CATALOG
            .iter()
            .filter(|a| match a.name {
                "command.run" => self.file.commands.iter().any(|c| allowed(c.class)),
                "logs.tail" => !self.file.logs.is_empty() && allowed(a.class),
                n if n.starts_with("service.") => {
                    !self.file.services.allowed.is_empty() && allowed(a.class)
                }
                "check.http" | "check.tcp" => self.file.network_checks.enabled && allowed(a.class),
                _ => allowed(a.class),
            })
            .map(|a| a.name.to_string())
            .collect();
        Capabilities {
            execution_enabled: self.file.execution.enabled,
            classes: self
                .file
                .execution
                .allow
                .iter()
                .map(|c| c.as_str().to_string())
                .collect(),
            actions,
            services: self.file.services.allowed.clone(),
            logs: self.file.logs.iter().map(|l| l.name.clone()).collect(),
            commands: self
                .file
                .commands
                .iter()
                .map(|c| CommandCap {
                    name: c.name.clone(),
                    class: c.class.as_str().to_string(),
                    args: c.args.keys().cloned().collect(),
                    timeout_secs: c.timeout_secs,
                    description: c.description.clone(),
                })
                .collect(),
        }
    }
}

/// `{name}` placeholders in one argv element.
fn placeholders(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find('{') {
        let after = &rest[i + 1..];
        match after.find('}') {
            Some(j) => {
                out.push(&after[..j]);
                rest = &after[j + 1..];
            }
            None => break,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::validate;
    use serde_json::json;

    const POLICY: &str = r#"
[execution]
allow = ["observe", "operate", "disruptive"]

[services]
allowed = ["nginx.service", "app.service"]

[[logs]]
name = "app"
file = "/var/log/app.log"

[[logs]]
name = "nginx"
journald_unit = "nginx.service"

[[commands]]
name = "disk-usage"
argv = ["df", "-h", "{path}"]
class = "observe"
[commands.args]
path = "/[A-Za-z0-9/_.-]{0,100}"

[[commands]]
name = "migrate"
argv = ["/opt/app/bin/migrate", "--to={version}"]
class = "disruptive"
timeout_secs = 300
[commands.args]
version = "[0-9]{1,6}"
"#;

    fn auth(p: &AgentPolicy, action: &str, params: serde_json::Value) -> Result<Resolved, String> {
        let (a, m) = validate(action, &params)?;
        p.authorize(a, &m)
    }

    #[test]
    fn default_policy_is_observe_only() {
        let p = AgentPolicy::parse("").unwrap();
        assert!(auth(&p, "system.info", json!(null)).is_ok());
        assert!(
            auth(&p, "service.restart", json!({"unit": "x"}))
                .unwrap_err()
                .contains("does not allow disruptive")
        );
        assert!(
            auth(&p, "check.tcp", json!({"host": "db", "port": 5432})).is_err(),
            "network checks off by default"
        );
        let caps = p.capabilities();
        assert!(caps.actions.contains(&"system.info".to_string()));
        assert!(!caps.actions.iter().any(|a| a.starts_with("service.")));
    }

    #[test]
    fn substituted_values_are_never_expanded_again() {
        let values = BTreeMap::from([("a", "{b}"), ("b", "x")]);
        assert_eq!(substitute("{a}-{b}-{c}-{", &values), "{b}-x-{c}-{");
        let p = AgentPolicy::parse(
            "[execution]\nallow = [\"observe\"]\n[[commands]]\nname = \"t\"\nargv = [\"echo\", \"{a}\", \"{b}\"]\nclass = \"observe\"\n[commands.args]\na = \"[{}a-z]{1,9}\"\nb = \"[a-z]{1,9}\"\n",
        )
        .unwrap();
        assert_eq!(
            auth(
                &p,
                "command.run",
                json!({"name": "t", "args": {"a": "{b}", "b": "x"}})
            )
            .unwrap(),
            Resolved::Command {
                argv: vec!["echo".into(), "{b}".into(), "x".into()],
                timeout_secs: 30
            }
        );
    }

    #[test]
    fn journald_units_must_be_unit_names() {
        let bad = "[[logs]]\nname = \"j\"\njournald_unit = \"--since=all\"\n";
        assert!(AgentPolicy::parse(bad).is_err());
        assert!(
            AgentPolicy::parse("[[logs]]\nname = \"j\"\njournald_unit = \"app.service\"\n").is_ok()
        );
    }

    #[test]
    fn services_logs_and_commands_resolve_only_when_listed() {
        let p = AgentPolicy::parse(POLICY).unwrap();
        assert_eq!(
            auth(&p, "service.restart", json!({"unit": "nginx.service"})).unwrap(),
            Resolved::Service {
                unit: "nginx.service".into()
            }
        );
        assert!(
            auth(&p, "service.restart", json!({"unit": "sshd.service"}))
                .unwrap_err()
                .contains("not in")
        );
        assert_eq!(
            auth(&p, "logs.tail", json!({"source": "app", "lines": 10})).unwrap(),
            Resolved::LogFile {
                path: "/var/log/app.log".into(),
                lines: 10
            }
        );
        assert!(auth(&p, "logs.tail", json!({"source": "shadow"})).is_err());
        assert_eq!(
            auth(
                &p,
                "command.run",
                json!({"name": "migrate", "args": {"version": "42"}})
            )
            .unwrap(),
            Resolved::Command {
                argv: vec!["/opt/app/bin/migrate".into(), "--to=42".into()],
                timeout_secs: 300
            }
        );
        // Patterns are anchored: a valid prefix with extra text is refused.
        assert!(
            auth(
                &p,
                "command.run",
                json!({"name": "migrate", "args": {"version": "42 --force"}})
            )
            .is_err()
        );
        assert!(
            auth(
                &p,
                "command.run",
                json!({"name": "migrate", "args": {"version": "42", "x": "1"}})
            )
            .is_err()
        );
        assert!(
            auth(&p, "command.run", json!({"name": "migrate"}))
                .unwrap_err()
                .contains("needs the argument")
        );
        assert!(auth(&p, "command.run", json!({"name": "rm"})).is_err());
        let (a, m) = validate(
            "command.run",
            &json!({"name": "disk-usage", "args": {"path": "/"}}),
        )
        .unwrap();
        assert_eq!(p.class_of(a, &m), Class::Observe);
    }

    #[test]
    fn kill_switch_leaves_only_observation() {
        let p =
            AgentPolicy::parse(&POLICY.replace("[execution]\n", "[execution]\nenabled = false\n"))
                .unwrap();
        assert!(auth(&p, "service.status", json!({"unit": "app.service"})).is_ok());
        assert!(
            auth(&p, "service.restart", json!({"unit": "app.service"}))
                .unwrap_err()
                .contains("disabled")
        );
        assert!(
            auth(
                &p,
                "command.run",
                json!({"name": "disk-usage", "args": {"path": "/"}})
            )
            .is_ok()
        );
        assert!(
            auth(
                &p,
                "command.run",
                json!({"name": "migrate", "args": {"version": "1"}})
            )
            .is_err()
        );
        assert!(!p.capabilities().execution_enabled);
    }

    #[test]
    fn bad_policies_are_refused() {
        for bad in [
            "[services]\nallowed = [\"a; rm\"]",
            "[[logs]]\nname = \"x\"",
            "[[logs]]\nname = \"x\"\nfile = \"/a\"\njournald_unit = \"b\"",
            "[[commands]]\nname = \"x\"\nargv = []",
            "[[commands]]\nname = \"x\"\nargv = [\"{p}\"]\n[commands.args]\np = \".*\"",
            "[[commands]]\nname = \"x\"\nargv = [\"ls\", \"{q}\"]",
            "[[commands]]\nname = \"x\"\nargv = [\"ls\"]\n[commands.args]\np = \"(\"",
            "[[commands]]\nname = \"x\"\nargv = [\"ls\"]\ntimeout_secs = 0",
            "[execution]\nallow = [\"root\"]",
            "[unknown]\nx = 1",
        ] {
            assert!(AgentPolicy::parse(bad).is_err(), "{bad}");
        }
    }
}
