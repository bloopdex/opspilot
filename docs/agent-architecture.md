# Agent architecture

The agent (`opspilot-agent`) is one binary that runs on each managed server as an unprivileged service user. It
reports the host's health and runs the actions its local policy allows. It always connects out to the control plane:
managed servers open no ports. Decisions: [ADR-004](adr/004-agent-pull-over-https.md),
[ADR-005](adr/005-agent-identity-and-signatures.md), [ADR-006](adr/006-typed-capabilities-and-agent-policy.md),
[ADR-008](adr/008-metrics-sampling.md).

## Components

```
 managed server                                              control plane
┌───────────────────────────────────────────┐              ┌───────────────────────────┐
│ opspilot-agent run                        │   HTTPS      │ opspilot-server           │
│  heartbeat thread ── every 15 s ─────────────────────────▶│ /agent/v1/heartbeat       │
│  poll loop ── long-poll (held ≤ 25 s) ───────────────────▶│ /agent/v1/poll ◀─ queue   │
│  workers (≤ 4) ── result (re-sent until acked) ──────────▶│ /agent/v1/result          │
│  /etc/opspilot/agent.toml (local policy, reloaded)        │                           │
│  /var/lib/opspilot: identity.json, executed.log, spool/   │                           │
└───────────────────────────────────────────┘              └───────────────────────────┘
```

## Enrollment

1. An admin adds the server in the dashboard and chooses **Enroll agent**. The control plane creates a one-time
   token: 256 random bits, valid 15 minutes, single use, stored only as a BLAKE3 hash.
2. On the server: `sudo -u opspilot opspilot-agent enroll --url https://ops.example.com --token ope_…`.
   The agent generates an **Ed25519 key pair locally**. It sends the public key, the token and host facts.
3. The control plane consumes the token and stores the public key. It returns the agent id, the protocol version
   and **its own public job-signing key**. The agent pins that key in `identity.json`; its private key is in `agent.key` (both mode 0600).

The private key never leaves the host. A copy of the control-plane database cannot be used to impersonate an agent.

Plain `http://` is accepted only for a control plane on the same machine (loopback). `--ca-file` pins a private CA.

## Signed requests (agent → control plane)

Every request after enrollment carries four headers:

| Header | Value |
|---|---|
| `x-opspilot-agent` | agent id |
| `x-opspilot-time` | Unix seconds |
| `x-opspilot-nonce` | 128 random bits, hex |
| `x-opspilot-signature` | Ed25519 signature (base64) over `opspilot-agent-v1\n{METHOD}\n{PATH}\n{time}\n{nonce}\n{sha256(body)}` |

The control plane rejects a clock skew beyond ±300 s and any nonce seen within that window (replay). It records a
nonce only after the signature verifies, so forged requests cannot fill the nonce table. A revoked or unknown agent
gets `401 agent_revoked` / `unknown_agent`. The agent then exits with **code 3**, and the systemd unit does not
restart it.

The signature covers the path and body, so a TLS-terminating proxy cannot change a request without detection.

## Heartbeat

Every 15 s the agent sends host facts, a metrics sample, the state of the services listed in its policy, and its
**capabilities**: the action classes, actions, services, log sources and commands its policy allows. The dashboard
offers only what the capabilities list. The control plane refuses anything else before it reaches the agent.

Agent status on the control plane: **online** (heartbeat less than 45 s ago), **stale** (less than 3 minutes),
**offline**, **revoked**, **enrolled** (enrolled but not seen yet) or **not enrolled**.

## Jobs

A job is created when the control plane accepts an execution request (see [security.md](security.md) for the
checks). It is stored as `queued` and the agent's held poll request is woken.

```json
{ "job": { "id": "job_…", "agent_id": "…", "action": "logs.tail", "params": { "source": "app", "lines": 200 },
           "issued_at": 1798000000, "expires_at": 1798000135, "timeout_secs": 20 },
  "signature": "…" }
```

The control plane signs `opspilot-job-v1\n` followed by the job's JSON (fields in the order shown). Before running anything, the agent
checks, in order:

1. The job id has the control plane's format (`job_` and 32 hex digits). Anything else is dropped: the id names
   a spool file.
2. The signature verifies against the **pinned** control-plane key.
3. `agent_id` is this agent, and the job has not expired.
4. The job id is not already in the ledger (`executed.log`). The agent then **appends it and fsyncs the ledger**.
5. **The local policy allows it**: the class is in `execution.allow`, `execution.enabled` is not false, and the
   service, log source or command is defined.

A failure at steps 2–3 or 5 is reported as `rejected` with the reason. Nothing ran. Because the ledger entry is
durable before the job starts, a job runs at most once, even across crashes and restarts. If the agent crashes mid-job, the job is never retried. The control plane reports
it as `lost` once its deadline passes.

### Execution

- **No shell.** Commands run as argv arrays with a cleared environment (only `PATH`, `LANG=C.UTF-8` and, on Windows,
  `SYSTEMROOT`/`WINDIR`/`COMSPEC`). Arguments of named commands are matched in full against the policy's regular
  expression and passed as one argv element.
- Output is capped at **64 KiB per stream** (`truncated` is set when it was cut). If a process the command started in
  the background keeps the output open, the agent waits at most 5 s after the command exits, then reports what it
  has (with a note in stderr).
- The timeout is the shorter of the job's and, for a named command, the host's `timeout_secs`.
- On timeout, the whole process group is killed (Unix: `kill -KILL -- -pgid`).
- Service control uses `systemctl` (optionally through `sudo -n`, see [configuration.md](configuration.md)) or
  `sc.exe`/`net` on Windows.
- At most 4 jobs run at once.

### Results

The result (status, exit code, stdout, stderr, structured data, timestamps) is written to `spool/` first, then
posted. It is re-sent until the control plane acknowledges it, so a network failure or a control-plane restart loses
no result. Posting a result is idempotent. A late result for a job already marked `lost` is still accepted and
recorded.

### States (control plane)

| Status | Meaning |
|---|---|
| `queued` | Accepted; waiting for the agent. Expires after 10 minutes if no agent takes it. |
| `dispatched` | The agent has the signed job. |
| `succeeded` / `failed` | The agent ran it; exit code and output are recorded. |
| `rejected` | The agent's policy or signature check refused it. It never ran. |
| `timed_out` | It ran past its timeout and was killed. |
| `lost` | Dispatched, but no result arrived by the deadline (dispatch + 120 s start window + timeout + 60 s). **Outcome unknown**: check the host before retrying. |
| `expired` | Never taken by an agent (for example the agent was offline). It never ran. |
| `cancelled` | Cancelled while queued (by a user, revocation or server deletion). It never ran. |

## Local state

| Path (Linux default) | Content |
|---|---|
| `/etc/opspilot/agent.toml` | Local policy, root-owned, readable by the agent. Reloaded when its modification time changes. |
| `/var/lib/opspilot/identity.json` | Agent id, pinned control-plane key, control-plane URL. Mode 0600. |
| `/var/lib/opspilot/agent.key` | The agent's Ed25519 private key (PKCS#8). Mode 0600. |
| `/var/lib/opspilot/executed.log` | Ledger of started job ids (kept 7 days). |
| `/var/lib/opspilot/spool/` | Results not yet acknowledged. |

On Windows the defaults are `%ProgramData%\OpsPilot\agent.toml` and `%ProgramData%\OpsPilot\agent\`.

## Metrics

The agent samples CPU, memory, swap, load, uptime, process count, network rates (loopback excluded) and disks (pseudo
filesystems excluded) with `sysinfo`. Each heartbeat carries one sample. The control plane keeps raw samples for 48
hours and 5-minute rollups for 30 days.

## Versions

The agent reports its version and protocol version (`1`). The control plane accepts protocol versions 1 to 1 and
reports both in **Settings → Control plane**. Compatibility rules for later versions: [upgrading.md](upgrading.md).
