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
| T15 | **SSRF from control-plane checks** | Checks are created by operators only. Cloud metadata addresses (169.254.0.0/16, 100.100.100.200, 192.0.0.192, fd00:ec2::/32, and their IPv4-mapped, IPv4-compatible and NAT64 spellings) are refused **in the resolver the HTTP client connects through**, so DNS rebinding between a check and the connection cannot bypass it. Redirects are not followed; response bodies are not stored. Agent-side checks use the same guard and are off by default. |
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
- The agent-request nonce table is in memory. For up to 5 minutes after a control-plane restart, a request captured
  before the restart could be replayed. Capturing one requires breaking TLS. A replayed poll could claim a job, which
  the real agent then never runs (it becomes `lost`), but it cannot make anything run.
- Viewers can read the output of every execution. Do not pass secrets as command arguments, and do not define
  commands that print secrets.
- Five failed sign-ins lock an account for 15 minutes. Anyone who knows a username can lock it (a denial of service,
  not access). The emergency recovery is `opspilot-server reset-password` on the host.
- Behind a reverse proxy (`--behind-proxy`), the client address comes from `X-Forwarded-For`. If the server is also
  reachable directly, a client can spoof that header and evade per-address rate limits. Bind to loopback or a
  private interface when behind a proxy.
- On Windows, a timed-out command's own child processes are not killed (no job object yet). On Unix, the whole
  process group is killed.

- An operator who can create alert rules can make noise (incidents, firing alerts) but cannot start anything: only an
  admin-made automation runs on an alert, and its rule is then admin-only.
- During an emergency stop, procedure steps fail to queue (with retries) instead of pausing. If the stop is lifted
  during a retry delay, a `when: failure` step (for example diagnostics) may then run. Cancel runs before lifting a
  stop if that matters.
- The alert pass holds the database lock while it evaluates all rules (at most 500); a very large fleet with many
  fleet-wide rules slows the API during the pass. Lists of procedures, automations, rules and resources are not paged.

## Security review (2.0)

An independent review (2026-12-27) of the 2.0 code (procedures, runs, approvals, automations, alerts, incidents,
resources) confirmed that every path to an execution re-checks the emergency stop, the catalog and the agent, that
approvals cannot be self-approved or decided twice, and that automations are admin-only with enforced limits. It
confirmed these issues, all fixed before 2.0.0, with tests (`authority_cannot_be_borrowed_or_doubled`,
`runs_continue_after_a_restart`):

| # | Severity | Issue | Fix |
|---|---|---|---|
| 1 | High | An operator could edit an alert rule an admin's automation used, and so run the automation (with its disruptive steps) on demand; deleting the rule deleted the automation | Changing or deleting a rule used by an automation needs the admin role |
| 2 | High | A step timeout failed the step even after the agent had taken the job, so a retry (or a failure step) ran alongside the original | Only a job still queued is given up; a taken job runs to its own end |
| 3 | Medium | A crash between queueing a step and recording it would queue the step again | The next tick adopts the unrecorded execution |
| 4 | Medium | Enabling an automation had no server-side typed confirmation | `confirm` with the automation's name is required to enable it (API and dashboard) |
| 5 | Low | Granted approvals and later run steps did not re-check the requester's account and role, or a class that changed since | Both are re-checked; a class outside what was authorized is refused |
| 6 | Low | A held request named a server id, which can be reused after a delete | The server name is stored with the request and compared at approval |
| 7 | Low | Unlimited alert rules, each evaluated under the database lock | At most 500 rules |

## Security review (1.0)

An independent review (2026-12-27) of the agent, the policy, the protocol and the API found no way to bypass the
two authorizations, the signatures or the at-most-once ledger. It confirmed six issues, all fixed before 1.0.0:

| # | Severity | Issue | Fix |
|---|---|---|---|
| 1 | High | HTTP checks resolved the host twice (check, then connect): DNS rebinding could reach a metadata service, with `body_contains` as an oracle | The address guard runs in the HTTP client's resolver; the blocklist covers more metadata addresses and spellings |
| 2 | Medium | Agent `check.http` had no metadata guard; agent `check.tcp` missed IPv4-mapped addresses | One guard in `opspilot-core`, used by the server and the agent |
| 3 | Medium | A command leaving a background process with its output open hung the job (and could fill all four job slots) | Output pipes are drained for at most 5 s after exit; job slots are released even on panic |
| 4 | Medium-low | Job ids were not validated: a forged or compromised control plane could name spool files outside the spool | Ids must match `job_` + 32 hex digits; only verified jobs enter the ledger |
| 5 | Low | The host's per-command `timeout_secs` was not applied by the agent | The shorter of the job's and the host's timeout applies |
| 6 | Low | The loopback check for plain-HTTP enrollment searched the URL text | The URL is parsed and its host compared exactly |

Also hardened: one-pass argument substitution (a value containing `{other}` stays literal), journald units
validated like service names, and overflow-safe time arithmetic in signature checks.
