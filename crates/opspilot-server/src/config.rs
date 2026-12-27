//! Server settings (flags or environment variables) and the startup rules for remote access
//! (docs/configuration.md § Remote access): plain HTTP only on loopback, otherwise TLS here or HTTPS at a reverse proxy.

use clap::Args;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Args, Debug, Clone)]
pub struct Settings {
    /// Address to listen on. Anything but loopback needs --tls-cert/--tls-key or --behind-proxy.
    #[arg(long, env = "OPSPILOT_BIND", default_value = "127.0.0.1:8080")]
    pub bind: SocketAddr,
    /// Directory for the state database and the job-signing key.
    #[arg(long, env = "OPSPILOT_DATA_DIR", default_value = "opspilot-data")]
    pub data_dir: PathBuf,
    /// Directory of the built dashboard (web/dist). Without it only the API is served.
    #[arg(long, env = "OPSPILOT_WEB_DIR")]
    pub web_dir: Option<PathBuf>,
    /// PEM certificate chain: serve HTTPS directly.
    #[arg(long, env = "OPSPILOT_TLS_CERT", requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for --tls-cert.
    #[arg(long, env = "OPSPILOT_TLS_KEY", requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// A reverse proxy terminates HTTPS in front of this server (requires an https --public-url).
    #[arg(long, env = "OPSPILOT_BEHIND_PROXY")]
    pub behind_proxy: bool,
    /// The URL users open, e.g. https://opspilot.example.com. Its host is accepted in the Host header.
    #[arg(long, env = "OPSPILOT_PUBLIC_URL")]
    pub public_url: Option<String>,
    /// More accepted Host names (comma separated), for example an internal DNS name or an IP address.
    #[arg(long, env = "OPSPILOT_ALLOWED_HOSTS", value_delimiter = ',')]
    pub allowed_hosts: Vec<String>,
    /// A session ends after this many minutes without a request.
    #[arg(long, env = "OPSPILOT_SESSION_IDLE_MINUTES", default_value_t = 30, value_parser = clap::value_parser!(u32).range(5..=1440))]
    pub session_idle_minutes: u32,
    /// A session ends this many hours after sign-in, active or not.
    #[arg(long, env = "OPSPILOT_SESSION_MAX_HOURS", default_value_t = 12, value_parser = clap::value_parser!(u32).range(1..=168))]
    pub session_max_hours: u32,
}

/// How clients reach the server; reported as-is on the settings page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// HTTPS terminated by this process.
    Tls,
    /// Plain HTTP to this process; a reverse proxy is declared to terminate HTTPS.
    Proxy,
    /// Plain HTTP on a loopback address: reachable only from this machine.
    Loopback,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tls => "tls",
            Transport::Proxy => "proxy",
            Transport::Loopback => "loopback-http",
        }
    }
    /// Whether cookies get the Secure attribute (the browser reaches us over HTTPS).
    pub fn secure_cookies(self) -> bool {
        self != Transport::Loopback
    }
}

impl Settings {
    /// The startup rules. An error explains what to set; the server does not start.
    pub fn transport(&self) -> Result<Transport, String> {
        if let Some(u) = &self.public_url
            && !(u.starts_with("https://") || u.starts_with("http://"))
        {
            return Err(format!(
                "--public-url must start with https:// or http://, not {u:?}"
            ));
        }
        if self.tls_cert.is_some() {
            if self.behind_proxy {
                return Err(
                    "choose one: --tls-cert/--tls-key (HTTPS here) or --behind-proxy (HTTPS at the proxy)".into(),
                );
            }
            if !self.bind.ip().is_loopback()
                && self.public_url.is_none()
                && self.allowed_hosts.is_empty()
            {
                return Err(
                    "set --public-url (or --allowed-hosts) to the name clients use to reach this server".into(),
                );
            }
            return Ok(Transport::Tls);
        }
        if self.behind_proxy {
            match &self.public_url {
                Some(u) if u.starts_with("https://") => return Ok(Transport::Proxy),
                _ => {
                    return Err(
                        "--behind-proxy needs --public-url https://…: the address users open at the proxy".into(),
                    );
                }
            }
        }
        if !self.bind.ip().is_loopback() {
            return Err(format!(
                "refusing to serve plain HTTP on {}: use --tls-cert/--tls-key, or put an HTTPS reverse proxy in front \
                 and pass --behind-proxy --public-url https://…, or bind to 127.0.0.1",
                self.bind
            ));
        }
        Ok(Transport::Loopback)
    }

    /// Host header names accepted (DNS-rebinding protection); ports are ignored.
    pub fn accepted_hosts(&self) -> Vec<String> {
        let mut h: Vec<String> = self
            .allowed_hosts
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        if let Some(u) = &self.public_url
            && let Some(host) = url_host(u)
        {
            h.push(host);
        }
        if self.bind.ip().is_loopback() || self.behind_proxy {
            h.extend(["localhost", "127.0.0.1", "[::1]"].map(String::from));
        }
        h.retain(|s| !s.is_empty());
        h.sort();
        h.dedup();
        h
    }
}

/// The host of an http(s) URL, lowercased, without port.
pub fn url_host(u: &str) -> Option<String> {
    let rest = u.split_once("://")?.1;
    let hostport = rest.split(['/', '?', '#']).next()?;
    Some(strip_port(hostport).to_ascii_lowercase())
}

/// `host:port` → `host`; keeps `[v6]` brackets.
pub fn strip_port(hostport: &str) -> &str {
    if hostport.starts_with('[') {
        return hostport.split_inclusive(']').next().unwrap_or(hostport);
    }
    hostport.rsplit_once(':').map_or(hostport, |(h, _)| h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct T {
        #[command(flatten)]
        s: Settings,
    }

    fn settings(args: &[&str]) -> Settings {
        let mut v = vec!["t"];
        v.extend(args);
        T::try_parse_from(v).unwrap().s
    }

    #[test]
    fn plain_http_is_refused_off_loopback() {
        assert_eq!(settings(&[]).transport(), Ok(Transport::Loopback));
        let e = settings(&["--bind", "0.0.0.0:8080"])
            .transport()
            .unwrap_err();
        assert!(e.contains("refusing to serve plain HTTP"), "{e}");
        // A proxy is declared only with an https public URL.
        assert!(
            settings(&["--bind", "0.0.0.0:8080", "--behind-proxy"])
                .transport()
                .is_err()
        );
        assert!(
            settings(&[
                "--bind",
                "0.0.0.0:8080",
                "--behind-proxy",
                "--public-url",
                "http://x.example"
            ])
            .transport()
            .is_err()
        );
        let s = settings(&[
            "--bind",
            "0.0.0.0:8080",
            "--behind-proxy",
            "--public-url",
            "https://w.example.com",
        ]);
        assert_eq!(s.transport(), Ok(Transport::Proxy));
        assert!(s.accepted_hosts().contains(&"w.example.com".to_string()));
        let t = settings(&[
            "--bind",
            "0.0.0.0:8443",
            "--tls-cert",
            "c.pem",
            "--tls-key",
            "k.pem",
        ]);
        assert!(
            t.transport().is_err(),
            "TLS off loopback still needs the public name"
        );
        let t = settings(&[
            "--bind",
            "0.0.0.0:8443",
            "--tls-cert",
            "c.pem",
            "--tls-key",
            "k.pem",
            "--allowed-hosts",
            "10.0.0.5",
        ]);
        assert_eq!(t.transport(), Ok(Transport::Tls));
        assert!(!Transport::Loopback.secure_cookies() && Transport::Proxy.secure_cookies());
    }

    #[test]
    fn hosts() {
        assert_eq!(
            url_host("https://W.Example.com:8443/x").as_deref(),
            Some("w.example.com")
        );
        assert_eq!(strip_port("[::1]:8080"), "[::1]");
        assert_eq!(strip_port("localhost:8080"), "localhost");
        assert_eq!(strip_port("localhost"), "localhost");
    }
}
