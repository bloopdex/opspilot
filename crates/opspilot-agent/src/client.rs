//! The signed HTTP client (ADR-005): every request carries the agent id, the time, a fresh nonce and an Ed25519
//! signature over method, path, time, nonce and the body hash.

use opspilot_core::protocol::{H_AGENT, H_NONCE, H_SIGNATURE, H_TIME};
use opspilot_core::sign::{self, Signer};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::time::Duration;

pub struct Client {
    agent: ureq::Agent,
    base: String,
    agent_id: String,
    /// Replaced when the key is rotated.
    key: std::sync::RwLock<Signer>,
}

/// A failed request: HTTP status (0 for transport errors), the server's error code and its message.
#[derive(Debug)]
pub struct Failure {
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.status == 0 {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{} {}: {}", self.status, self.code, self.message)
        }
    }
}

impl Failure {
    /// The agent must stop: it was revoked or is unknown (re-enrollment needed).
    pub fn is_fatal(&self) -> bool {
        self.status == 401 && (self.code == "agent_revoked" || self.code == "unknown_agent")
    }

    /// The control plane answered and refused (4xx). Anything else (no answer, a 5xx) leaves the outcome unknown.
    /// Used for a rotation request signed with the current key: a refusal means the new key was not stored.
    pub fn is_refusal(&self) -> bool {
        (400..500).contains(&self.status)
    }
}

pub fn http_agent(
    ca_file: Option<&std::path::Path>,
    timeout: Duration,
) -> Result<ureq::Agent, String> {
    let mut tls = ureq::tls::TlsConfig::builder();
    if let Some(ca) = ca_file {
        let pem = std::fs::read(ca).map_err(|e| format!("cannot read {}: {e}", ca.display()))?;
        let certs: Vec<_> = ureq::tls::parse_pem(&pem)
            .filter_map(|i| match i {
                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        if certs.is_empty() {
            return Err(format!("{} holds no certificate", ca.display()));
        }
        tls = tls.root_certs(ureq::tls::RootCerts::new_with_certs(&certs));
    }
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .tls_config(tls.build())
        .user_agent(format!("opspilot-agent/{}", opspilot_core::VERSION))
        .build()
        .new_agent())
}

fn decode<T: DeserializeOwned>(
    res: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<T, Failure> {
    let mut res = res.map_err(|e| Failure {
        status: 0,
        code: "transport".into(),
        message: e.to_string(),
    })?;
    let status = res.status().as_u16();
    let body = res
        .body_mut()
        .with_config()
        .limit(8 * 1024 * 1024)
        .read_to_vec()
        .unwrap_or_default();
    if (200..300).contains(&status) {
        return serde_json::from_slice(&body).map_err(|e| Failure {
            status,
            code: "bad_response".into(),
            message: e.to_string(),
        });
    }
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    Err(Failure {
        status,
        code: v["error"]["code"]
            .as_str()
            .unwrap_or("http_error")
            .to_string(),
        message: v["error"]["message"].as_str().map_or_else(
            || String::from_utf8_lossy(&body).chars().take(300).collect(),
            String::from,
        ),
    })
}

/// Enrollment is the one unsigned request (it carries the one-time token).
pub fn enroll(
    agent: &ureq::Agent,
    base: &str,
    req: &opspilot_core::protocol::EnrollRequest,
) -> Result<opspilot_core::protocol::EnrollResponse, Failure> {
    let body = serde_json::to_vec(req).expect("serializes");
    decode(
        agent
            .post(format!("{}/agent/v1/enroll", base.trim_end_matches('/')))
            .header("content-type", "application/json")
            .send(&body[..]),
    )
}

impl Client {
    pub fn new(agent: ureq::Agent, base: &str, agent_id: &str, key: Signer) -> Client {
        Client {
            agent,
            base: base.trim_end_matches('/').to_string(),
            agent_id: agent_id.to_string(),
            key: std::sync::RwLock::new(key),
        }
    }

    /// Signs further requests with `key`; returns the previous one.
    pub fn set_key(&self, key: Signer) -> Signer {
        std::mem::replace(
            &mut *self.key.write().unwrap_or_else(|p| p.into_inner()),
            key,
        )
    }

    pub fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, Failure> {
        let body = serde_json::to_vec(body).expect("serializes");
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).expect("the system random number generator works");
        let nonce = opspilot_core::hex(&nonce);
        let time = crate::now();
        let sig = self
            .key
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .sign(&sign::request_message("POST", path, time, &nonce, &body));
        decode(
            self.agent
                .post(format!("{}{path}", self.base))
                .header("content-type", "application/json")
                .header(H_AGENT, &self.agent_id)
                .header(H_TIME, time.to_string())
                .header(H_NONCE, &nonce)
                .header(H_SIGNATURE, &sig)
                .send(&body[..]),
        )
    }
}
