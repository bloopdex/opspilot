//! The action catalog (ADR-006). An action is a name, a class, a typed parameter schema and a timeout. Nothing
//! outside this catalog can be executed, and no parameter is ever handed to a shell. The control plane and the agent
//! both call [`validate`]; the agent additionally applies its local [`crate::policy::AgentPolicy`].

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// How much an action can change. Policies map classes to required roles; the agent policy allows classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    /// Reads state; changes nothing.
    Observe,
    /// Changes state in a way that does not interrupt a running service (start a stopped service, run a maintenance
    /// command).
    Operate,
    /// Interrupts or stops something that may be serving users (restart, stop).
    Disruptive,
}

impl Class {
    pub const ALL: [Class; 3] = [Class::Observe, Class::Operate, Class::Disruptive];
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Observe => "observe",
            Class::Operate => "operate",
            Class::Disruptive => "disruptive",
        }
    }
    pub fn parse(s: &str) -> Option<Class> {
        match s {
            "observe" => Some(Class::Observe),
            "operate" => Some(Class::Operate),
            "disruptive" => Some(Class::Disruptive),
            _ => None,
        }
    }
}

/// A parameter's type and limits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// A service name: systemd unit or Windows service, `[A-Za-z0-9@._:-]`, 1–128, not starting with `-`.
    Unit,
    /// A policy-defined name (log source, command): `[a-z0-9][a-z0-9._-]{0,63}`.
    Name,
    Int {
        min: i64,
        max: i64,
    },
    Choice(&'static [&'static str]),
    /// An http(s) URL, at most 2048 characters, no whitespace or control characters.
    Url,
    /// A host name or IP address literal.
    Host,
    /// Named string arguments for `command.run`; each value at most 256 characters, no control characters.
    /// The agent checks each against the command's own pattern.
    Args,
}

#[derive(Debug, Clone, Copy)]
pub struct Param {
    pub name: &'static str,
    pub kind: Kind,
    pub required: bool,
    pub help: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct Action {
    pub name: &'static str,
    /// The class; for `command.run` the class comes from the agent's definition of the named command.
    pub class: Class,
    pub params: &'static [Param],
    pub timeout_secs: u64,
    pub summary: &'static str,
}

const fn p(name: &'static str, kind: Kind, required: bool, help: &'static str) -> Param {
    Param {
        name,
        kind,
        required,
        help,
    }
}

const UNIT: Param = p(
    "unit",
    Kind::Unit,
    true,
    "service name, as listed in the agent policy",
);

pub const CATALOG: &[Action] = &[
    Action {
        name: "system.info",
        class: Class::Observe,
        params: &[],
        timeout_secs: 15,
        summary: "Operating system, kernel, CPU, memory, disks and uptime",
    },
    Action {
        name: "process.list",
        class: Class::Observe,
        params: &[
            p(
                "sort",
                Kind::Choice(&["cpu", "memory"]),
                false,
                "order by cpu (default) or memory",
            ),
            p(
                "limit",
                Kind::Int { min: 1, max: 200 },
                false,
                "number of processes (default 25)",
            ),
        ],
        timeout_secs: 15,
        summary: "Top processes by CPU or memory",
    },
    Action {
        name: "service.status",
        class: Class::Observe,
        params: &[UNIT],
        timeout_secs: 15,
        summary: "Whether a service is active",
    },
    Action {
        name: "service.start",
        class: Class::Operate,
        params: &[UNIT],
        timeout_secs: 60,
        summary: "Start a stopped service",
    },
    Action {
        name: "service.stop",
        class: Class::Disruptive,
        params: &[UNIT],
        timeout_secs: 60,
        summary: "Stop a service",
    },
    Action {
        name: "service.restart",
        class: Class::Disruptive,
        params: &[UNIT],
        timeout_secs: 90,
        summary: "Restart a service",
    },
    Action {
        name: "logs.tail",
        class: Class::Observe,
        params: &[
            p(
                "source",
                Kind::Name,
                true,
                "log source name from the agent policy",
            ),
            p(
                "lines",
                Kind::Int { min: 1, max: 2000 },
                false,
                "number of lines (default 200)",
            ),
        ],
        timeout_secs: 20,
        summary: "Last lines of a named log source",
    },
    Action {
        name: "command.run",
        class: Class::Operate,
        params: &[
            p(
                "name",
                Kind::Name,
                true,
                "command name from the agent policy",
            ),
            p(
                "args",
                Kind::Args,
                false,
                "named arguments the command declares",
            ),
        ],
        timeout_secs: 600,
        summary: "Run a command the agent policy defines (argv, never a shell)",
    },
    Action {
        name: "check.http",
        class: Class::Observe,
        params: &[
            p(
                "url",
                Kind::Url,
                true,
                "http or https URL, fetched from the server",
            ),
            p(
                "expect_status",
                Kind::Int { min: 100, max: 599 },
                false,
                "expected status (default: any 2xx/3xx)",
            ),
        ],
        timeout_secs: 20,
        summary: "HTTP request from the server: status and latency (no body is returned)",
    },
    Action {
        name: "check.tcp",
        class: Class::Observe,
        params: &[
            p("host", Kind::Host, true, "host name or address"),
            p("port", Kind::Int { min: 1, max: 65535 }, true, "TCP port"),
        ],
        timeout_secs: 15,
        summary: "TCP connect from the server (for example to a database)",
    },
];

pub fn find(name: &str) -> Option<&'static Action> {
    CATALOG.iter().find(|a| a.name == name)
}

fn check_kind(kind: Kind, v: &Value) -> Result<Value, String> {
    let text = |max: usize| -> Result<&str, String> {
        let s = v.as_str().ok_or("must be a string")?;
        if s.is_empty() || s.chars().count() > max {
            return Err(format!("must have 1–{max} characters"));
        }
        if s.chars().any(char::is_control) {
            return Err("must not contain control characters".into());
        }
        Ok(s)
    };
    match kind {
        Kind::Unit => {
            let s = text(128)?;
            if s.starts_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"@._:-".contains(&b))
            {
                return Err(
                    "is not a service name (letters, digits, @ . _ : -; not starting with -)"
                        .into(),
                );
            }
            Ok(v.clone())
        }
        Kind::Name => {
            let s = text(64)?;
            let b = s.as_bytes();
            if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
                || !b
                    .iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
            {
                return Err("is not a name (lowercase letters, digits, . _ -)".into());
            }
            Ok(v.clone())
        }
        Kind::Int { min, max } => {
            let n = v.as_i64().ok_or("must be an integer")?;
            if n < min || n > max {
                return Err(format!("must be between {min} and {max}"));
            }
            Ok(v.clone())
        }
        Kind::Choice(opts) => {
            let s = v.as_str().ok_or("must be a string")?;
            if !opts.contains(&s) {
                return Err(format!("must be one of {}", opts.join(", ")));
            }
            Ok(v.clone())
        }
        Kind::Url => {
            let s = text(2048)?;
            let rest = s
                .strip_prefix("http://")
                .or_else(|| s.strip_prefix("https://"))
                .ok_or("must start with http:// or https://")?;
            if rest.is_empty() || s.chars().any(char::is_whitespace) {
                return Err("is not a URL".into());
            }
            Ok(v.clone())
        }
        Kind::Host => {
            let s = text(253)?;
            if s.starts_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
            {
                return Err("is not a host name or address".into());
            }
            Ok(v.clone())
        }
        Kind::Args => {
            let m = v
                .as_object()
                .ok_or("must be an object of named string arguments")?;
            if m.len() > 16 {
                return Err("has more than 16 arguments".into());
            }
            for (k, a) in m {
                check_kind(Kind::Name, &Value::String(k.clone()))
                    .map_err(|e| format!("argument name {k:?} {e}"))?;
                let s = a
                    .as_str()
                    .ok_or_else(|| format!("argument {k} must be a string"))?;
                if s.chars().count() > 256 || s.chars().any(char::is_control) {
                    return Err(format!(
                        "argument {k} must have at most 256 characters and no control characters"
                    ));
                }
            }
            Ok(v.clone())
        }
    }
}

/// Validates `params` (a JSON object, or null for none) against the action's schema. Unknown and missing required
/// parameters are errors. Returns the action and the normalized parameter object.
pub fn validate(
    action: &str,
    params: &Value,
) -> Result<(&'static Action, Map<String, Value>), String> {
    let a = find(action).ok_or_else(|| format!("unknown action {action:?}"))?;
    let given = match params {
        Value::Null => Map::new(),
        Value::Object(m) => m.clone(),
        _ => return Err("parameters must be an object".into()),
    };
    for k in given.keys() {
        if !a.params.iter().any(|p| p.name == k) {
            return Err(format!("{action} has no parameter {k:?}"));
        }
    }
    let mut out = Map::new();
    for p in a.params {
        match given.get(p.name) {
            None | Some(Value::Null) if p.required => {
                return Err(format!(
                    "{action} needs the parameter {:?} ({})",
                    p.name, p.help
                ));
            }
            None | Some(Value::Null) => {}
            Some(v) => {
                out.insert(
                    p.name.into(),
                    check_kind(p.kind, v).map_err(|e| format!("{} {e}", p.name))?,
                );
            }
        }
    }
    Ok((a, out))
}

/// A short human description of a request, for history and audit: `service.restart unit=nginx`.
pub fn describe(action: &str, params: &Map<String, Value>) -> String {
    let mut s = action.to_string();
    for (k, v) in params {
        match v {
            Value::String(x) => s.push_str(&format!(" {k}={x}")),
            Value::Object(m) => {
                for (ak, av) in m {
                    s.push_str(&format!(" {ak}={}", av.as_str().unwrap_or("")));
                }
            }
            other => s.push_str(&format!(" {k}={other}")),
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catalog_names_are_unique_and_found() {
        for a in CATALOG {
            assert_eq!(CATALOG.iter().filter(|b| b.name == a.name).count(), 1);
            assert!(find(a.name).is_some());
            assert!(a.timeout_secs > 0 && a.timeout_secs <= 600);
        }
        assert!(find("shell.exec").is_none(), "there is no shell action");
    }

    #[test]
    fn units_refuse_injection() {
        assert!(validate("service.restart", &json!({"unit": "nginx.service"})).is_ok());
        assert!(validate("service.restart", &json!({"unit": "app@1.service"})).is_ok());
        for bad in [
            "nginx; rm -rf /",
            "$(id)",
            "a b",
            "-H",
            "--help",
            "x`id`",
            "a\nb",
            "",
            "../../etc/passwd",
            "a|b",
        ] {
            assert!(
                validate("service.restart", &json!({ "unit": bad })).is_err(),
                "{bad:?} accepted"
            );
        }
    }

    #[test]
    fn required_unknown_and_types() {
        assert!(
            validate("service.restart", &json!({}))
                .unwrap_err()
                .contains("needs the parameter")
        );
        assert!(
            validate("service.restart", &json!({"unit": "a", "x": 1}))
                .unwrap_err()
                .contains("no parameter")
        );
        assert!(validate("logs.tail", &json!({"source": "app", "lines": "10"})).is_err());
        assert!(validate("logs.tail", &json!({"source": "app", "lines": 5000})).is_err());
        assert!(validate("logs.tail", &json!({"source": "App"})).is_err());
        assert!(validate("logs.tail", &json!({"source": "/var/log/syslog"})).is_err());
        assert!(validate("process.list", &Value::Null).is_ok());
        assert!(validate("process.list", &json!({"sort": "name"})).is_err());
        assert!(validate("nope", &Value::Null).is_err());
        assert!(validate("system.info", &json!([1])).is_err());
    }

    #[test]
    fn urls_hosts_args() {
        assert!(validate("check.http", &json!({"url": "https://example.com/health"})).is_ok());
        assert!(validate("check.http", &json!({"url": "file:///etc/passwd"})).is_err());
        assert!(validate("check.http", &json!({"url": "https://a b"})).is_err());
        assert!(validate("check.tcp", &json!({"host": "db.internal", "port": 5432})).is_ok());
        assert!(validate("check.tcp", &json!({"host": "-oProxyCommand", "port": 22})).is_err());
        assert!(validate("check.tcp", &json!({"host": "db", "port": 0})).is_err());
        let (_, m) = validate(
            "command.run",
            &json!({"name": "vacuum", "args": {"db": "main"}}),
        )
        .unwrap();
        assert_eq!(
            describe("command.run", &m),
            "command.run db=main name=vacuum"
        );
        assert!(
            validate(
                "command.run",
                &json!({"name": "x", "args": {"Bad Name": "v"}})
            )
            .is_err()
        );
        assert!(
            validate(
                "command.run",
                &json!({"name": "x", "args": {"a": "line\nbreak"}})
            )
            .is_err()
        );
        assert!(validate("command.run", &json!({"name": "x", "args": {"a": 1}})).is_err());
    }
}
