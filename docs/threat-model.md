# Threat model

OpsPilot executes actions on real servers. This document defines what is trusted, what is not, and which control
answers which threat. Every control listed here has a test named in `docs/testing.md`; a control without a test is
marked **(untested)**.

## Assets

- **A1** The ability to execute actions on managed servers.
- **A2** Control-plane state: users, sessions, API tokens, agent keys, the server signing key, audit log.
- **A3** Data agents return: metrics, process lists, log excerpts, command output.
- **A4** Availability of the control plane and of managed services.

## Trust boundaries

```
 Browser / CLI ──(B1: HTTPS, session or API token)──> Control plane ──(B2: HTTPS, signed requests)──> Agent
                                                          │                                           │
                                                     state.db (B3)                        local policy file (B4)
                                                                                           OS (B5: service manager, files)
```

- **B1** Operators to the control plane: authenticated per request; role + policy decides.
- **B2** Agents to the control plane: the agent always initiates; both directions are authenticated with Ed25519
  signatures independent of TLS.
- **B3** The control plane's database and key files: protected by file permissions.
- **B4** The agent's policy file (`agent.toml`): owned by root, read-only to the agent. **The control plane cannot
  change it.** It is the last authorization step before anything executes.
- **B5** The agent process runs as an unprivileged user; privileged actions go through narrowly scoped sudo rules
  the host owner writes.

## Threats and controls

| # | Threat | Controls |
|---|---|---|
| T1 | **Compromised control plane** issues malicious jobs | Agent-side policy (B4): only actions, services, log sources and commands the host owner listed can run; typed parameters validated again on the agent; no shell; agent runs unprivileged. A compromised control plane can do at most what every host allowed. |
| T2 | **Compromised agent** attacks the control plane or other hosts | Each agent has its own key; it can only read jobs addressed to it and post results for its own jobs; results are size-limited and rendered as text (no HTML); revocation is immediate. An agent cannot address another server. |
| T3 | **Stolen operator credentials** | Argon2id hashes, lockout after 5 failures, rate limits, session idle/absolute expiry, API tokens hashed with expiry and revocation, disruptive actions can require a second person's approval. |
| T4 | **Unauthorized operator** (insufficient role) | Server-side role check on every request; actions classified observe/operate/disruptive with minimum roles; policy evaluated on the server at request time and again at dispatch. |
| T5 | **Malicious automation definition** | Automation runs only with an explicit policy that names allowed action classes; disruptive automation is off by default; rate limits and cooldowns per trigger; every automated execution is attributed to its policy. (v2) |
| T6 | **Replay of operational requests** | Agent requests carry timestamp + nonce, signed; the server rejects stale timestamps (±300 s) and reused nonces. Jobs carry a unique id and an expiry, signed by the control plane; the agent records executed job ids and refuses repeats and expired jobs. |
| T7 | **Agent impersonation** | Enrollment needs a one-time, 15-minute, hashed token bound to one server record; the agent's private key never leaves the host; every request is signed. Re-enrollment replaces the key and is audited. |
| T8 | **Network interception** | TLS required off loopback (startup refuses plain HTTP on a public address); signatures protect integrity even behind a TLS-terminating proxy; agent can pin a CA file. |
| T9 | **Malicious procedure / action parameters** | Parameters are typed and validated against per-action schemas (unit names, log source names, integer ranges); `command.run` uses argv arrays from the agent's policy with per-parameter regexes; no string is ever passed to a shell. |
| T10 | **Privilege escalation** inside OpsPilot | Role changes are admin-only and audited; the last admin cannot be demoted or disabled; approvals cannot be granted by the requester. |
| T11 | **Audit tampering** | Audit rows are append-only through the API (no update/delete endpoints). v4 adds a hash chain so offline edits are detectable. |
| T12 | **Unauthorized infrastructure access** via OpsPilot as a pivot | No interactive shell, no file upload, no arbitrary URLs from agents (HTTP checks from agents only if the agent policy allows them; response bodies never returned); emergency stop halts all execution. |
| T13 | **Web attacks** (XSS, CSRF, clickjacking, DNS rebinding) | React escaping, strict CSP (`script-src 'self'`), SameSite=Strict HttpOnly cookie + CSRF header token, Origin check, Host allow-list, `frame-ancestors 'none'`. |
| T14 | **Path traversal** | Static file server resolves component-wise; log sources are names mapped by the agent policy, never paths from the network. |
| T15 | **SSRF from control-plane checks** | Checks are created by operators only; cloud metadata addresses (169.254.0.0/16, fd00:ec2::254) are refused; response bodies are not stored. |
| T16 | **Resource exhaustion** | Request rate limits per client, body size limits, output size caps on the agent (64 KiB per stream), execution timeouts with process kill, bounded long-poll. |

## Emergency mechanisms

- **Emergency stop** (admin): a single flag in state. While set, no job is dispatched, queued jobs are held,
  procedures pause; the dashboard shows a red banner. Audited.
- **Agent revocation** (admin): the agent's key is marked revoked; its next request gets 401 and it stops polling.
  Pending jobs for it are cancelled.
- **Local kill switch** on a host: `execution.enabled = false` in `agent.toml` makes the agent refuse all
  non-observe actions regardless of the control plane.

## Residual risks (accepted, documented)

- A compromised control plane can still run every action the hosts allow, and read observations. Hosts should
  allow only what they need.
- The control plane signing key is stored on disk next to the database; an attacker with file access to the
  control plane host can sign jobs. Mitigated by B4, not prevented.
- Clock skew greater than 5 minutes breaks agent authentication; documented in troubleshooting.
