//! Agent protocol v1 (docs/agent-architecture.md). JSON over HTTPS; the agent always initiates. Every agent request
//! except enrollment is signed ([`crate::sign`]); every job is signed by the control plane.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The protocol version this build speaks. The control plane accepts [`MIN_PROTOCOL`]..=[`PROTOCOL`].
pub const PROTOCOL: u32 = 1;
pub const MIN_PROTOCOL: u32 = 1;

/// Request headers of a signed agent request.
pub const H_AGENT: &str = "x-opspilot-agent";
pub const H_TIME: &str = "x-opspilot-time";
pub const H_NONCE: &str = "x-opspilot-nonce";
pub const H_SIGNATURE: &str = "x-opspilot-signature";

/// Largest accepted clock difference between agent and control plane, in seconds.
pub const MAX_SKEW_SECS: i64 = 300;
/// Output kept per stream (stdout, stderr) of one job.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub agent_version: String,
    pub protocol: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    /// The agent's Ed25519 public key, base64.
    pub public_key: String,
    pub host: HostInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: String,
    pub server_id: i64,
    pub server_name: String,
    /// The control plane's Ed25519 job-signing public key, base64. The agent pins it.
    pub control_plane_key: String,
    pub heartbeat_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Disk {
    pub mount: String,
    pub used: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct MetricSample {
    pub cpu_pct: f64,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub uptime_secs: u64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub process_count: u64,
    pub disks: Vec<Disk>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServiceState {
    pub unit: String,
    /// active, inactive, failed, activating, deactivating or unknown.
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CommandCap {
    pub name: String,
    pub class: String,
    pub args: Vec<String>,
    pub timeout_secs: u64,
    #[serde(default)]
    pub description: Option<String>,
}

/// What this host allows, derived from its policy file.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Capabilities {
    pub execution_enabled: bool,
    pub classes: Vec<String>,
    pub actions: Vec<String>,
    pub services: Vec<String>,
    pub logs: Vec<String>,
    pub commands: Vec<CommandCap>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heartbeat {
    pub host: HostInfo,
    pub metrics: MetricSample,
    pub capabilities: Capabilities,
    pub services: Vec<ServiceState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    pub heartbeat_secs: u64,
    pub server_time: i64,
    /// An administrator asked this agent to replace its key (3.0). Older agents ignore the field.
    #[serde(default)]
    pub rotate_key: bool,
}

/// `POST /agent/v1/rotate`, signed with the current key: the agent's new Ed25519 public key (base64). Repeating it
/// signed with the new key confirms a rotation the agent did not see complete.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateRequest {
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateResponse {
    pub rotated_at: i64,
}

/// A unit of work for one agent. Field order is the signed canonical order; params keys are sorted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Job {
    pub id: String,
    pub agent_id: String,
    pub action: String,
    pub params: Map<String, Value>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedJob {
    pub job: Job,
    /// Ed25519 signature by the control plane over [`crate::sign::job_message`], base64.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PollResponse {
    pub job: Option<SignedJob>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Succeeded,
    Failed,
    /// The agent refused the job (signature, expiry, replay or local policy). Nothing was executed.
    Rejected,
    TimedOut,
}

impl ResultStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ResultStatus::Succeeded => "succeeded",
            ResultStatus::Failed => "failed",
            ResultStatus::Rejected => "rejected",
            ResultStatus::TimedOut => "timed_out",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JobResult {
    pub job_id: String,
    pub status: ResultStatus,
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    /// Structured output (system.info, process.list, service.status, checks).
    #[serde(default)]
    pub data: Value,
    /// Why it failed or was rejected, in words.
    #[serde(default)]
    pub error: Option<String>,
    pub started_at: i64,
    pub finished_at: i64,
    #[serde(default)]
    pub truncated: bool,
}
