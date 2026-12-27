//! Ed25519 signatures (ADR-005) with `ring`. Agents sign requests; the control plane signs jobs.

use crate::protocol::Job;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};

pub fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s.trim()).ok()
}

/// SHA-256 of bytes, lowercase hex.
pub fn sha256_hex(b: &[u8]) -> String {
    crate::hex(ring::digest::digest(&ring::digest::SHA256, b).as_ref())
}

/// An Ed25519 key pair, stored as PKCS#8.
pub struct Signer {
    pair: Ed25519KeyPair,
}

impl Signer {
    /// A new key pair; returns the signer and its PKCS#8 bytes for storage.
    pub fn generate() -> (Signer, Vec<u8>) {
        let rng = ring::rand::SystemRandom::new();
        let doc =
            Ed25519KeyPair::generate_pkcs8(&rng).expect("the system random number generator works");
        let bytes = doc.as_ref().to_vec();
        (
            Signer::from_pkcs8(&bytes).expect("a freshly generated key parses"),
            bytes,
        )
    }

    pub fn from_pkcs8(b: &[u8]) -> Result<Signer, String> {
        Ed25519KeyPair::from_pkcs8(b)
            .map(|pair| Signer { pair })
            .map_err(|_| "not an Ed25519 PKCS#8 key".to_string())
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    pub fn sign(&self, msg: &[u8]) -> String {
        b64(self.pair.sign(msg).as_ref())
    }
}

/// Whether `sig` (base64) is `public_key`'s signature of `msg`.
pub fn verify(public_key: &[u8], msg: &[u8], sig: &str) -> bool {
    let Some(sig) = unb64(sig) else { return false };
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(msg, &sig)
        .is_ok()
}

/// The bytes an agent signs for one request. The path includes the query string.
pub fn request_message(method: &str, path: &str, time: i64, nonce: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "opspilot-agent-v1\n{}\n{path}\n{time}\n{nonce}\n{}",
        method.to_ascii_uppercase(),
        sha256_hex(body)
    )
    .into_bytes()
}

/// The bytes the control plane signs for a job: a domain prefix and the job's canonical JSON.
pub fn job_message(job: &Job) -> Vec<u8> {
    let mut m = b"opspilot-job-v1\n".to_vec();
    m.extend(serde_json::to_vec(job).expect("a job serializes"));
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requests_sign_and_tampering_fails() {
        let (s, pkcs8) = Signer::generate();
        let pk = s.public_key();
        let m = request_message("post", "/agent/v1/heartbeat", 100, "n1", b"{}");
        let sig = s.sign(&m);
        assert!(verify(&pk, &m, &sig));
        for other in [
            request_message("POST", "/agent/v1/heartbeat", 101, "n1", b"{}"),
            request_message("POST", "/agent/v1/heartbeat", 100, "n2", b"{}"),
            request_message("POST", "/agent/v1/heartbeatx", 100, "n1", b"{}"),
            request_message("POST", "/agent/v1/heartbeat", 100, "n1", b"{ }"),
        ] {
            assert!(!verify(&pk, &other, &sig));
        }
        let (s2, _) = Signer::generate();
        assert!(
            !verify(&s2.public_key(), &m, &sig),
            "another key's signature fails"
        );
        assert!(!verify(&pk, &m, "not base64!"));
        assert_eq!(Signer::from_pkcs8(&pkcs8).unwrap().public_key(), pk);
        assert!(Signer::from_pkcs8(b"junk").is_err());
    }

    #[test]
    fn jobs_are_canonical_and_bound_to_every_field() {
        let (s, _) = Signer::generate();
        let job = Job {
            id: "j1".into(),
            agent_id: "a1".into(),
            action: "service.restart".into(),
            params: json!({"unit": "nginx", "b": 1})
                .as_object()
                .unwrap()
                .clone(),
            issued_at: 10,
            expires_at: 20,
            timeout_secs: 90,
        };
        let sig = s.sign(&job_message(&job));
        // Parameter order on the wire does not matter: keys are sorted.
        let reparsed: Job = serde_json::from_str(&serde_json::to_string(&job).unwrap()).unwrap();
        assert!(verify(&s.public_key(), &job_message(&reparsed), &sig));
        let mut j = job.clone();
        j.agent_id = "a2".into();
        assert!(!verify(&s.public_key(), &job_message(&j), &sig));
        let mut j = job.clone();
        j.params.insert("unit".into(), json!("sshd"));
        assert!(!verify(&s.public_key(), &job_message(&j), &sig));
        let mut j = job;
        j.expires_at = 9_999;
        assert!(!verify(&s.public_key(), &job_message(&j), &sig));
    }
}
