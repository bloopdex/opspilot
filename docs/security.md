# Security

This page explains how OpsPilot's protections work in daily use. The threat analysis behind them (assets, trust
boundaries, threats T1–T16, residual risks) is in [threat-model.md](threat-model.md). To report a vulnerability, see
[SECURITY.md](../SECURITY.md).

## Principles

- **Nothing runs because a button was clicked.** An execution is a request. It is validated, checked against
  policy, recorded with its reasons, signed, and checked again on the host.
- **Two authorizations.** The control plane decides *who* may request *what class* of action. The agent's local
  `agent.toml` decides *what this host accepts*. The control plane cannot change the agent's policy. A compromised
  control plane can only request what every host already allows.
- **No shell.** There is no "run arbitrary command" endpoint and no shell interpolation anywhere. Commands are argv
  arrays that the host defines.
- **Observation is separate from execution.** Viewers see everything except administration and cannot execute. A new
  agent is observe-only.
- **Least privilege on hosts.** The agent runs as the unprivileged `opspilot` user. Service control is granted per
  service through sudoers lines that you review.

## The path of an execution

| Step | Where | Refused with |
|---|---|---|
| 1. Authentication: session cookie plus CSRF header, or an API token | control plane | 401 / 403 |
| 2. Role ≥ operator; at most 60 requests per minute per user | control plane | 403 / 429 |
| 3. Parameters validated against the typed catalog (names, units, URLs, integer ranges, argument maps) | control plane | 422 `invalid` |
| 4. The server has an active agent that advertises this action, service, log source or command | control plane | 409 `not_allowed_by_agent` |
| 5. Emergency stop not engaged | control plane | 423 `emergency_stop` |
| 6. Role ≥ the minimum role for the action's class (Settings → *Who may run what*) | control plane | 403 |
| 7. Disruptive: the server name typed as confirmation | control plane | 428 `confirmation_required` |
| 8. Stored with the decision text (for example `allowed: disruptive action; role admin ≥ required admin; confirmed by typing the server name`); audited unless observe | control plane | — |
| 9. Signed with the control-plane key; delivered only to the addressed agent | control plane | — |
| 10. Signature verified against the pinned key; addressee, expiry and ledger checked | agent | `rejected` |
| 11. Local policy: class allowed, execution enabled, service/log/command defined, argument patterns match | agent | `rejected` |
| 12. Job id fsynced to the ledger, then run once (argv, cleared environment, timeout, output cap) | agent | — |

Refusals at steps 2 and 5–6 are written to the audit log with the reason.

## Risk classes and roles

| Class | Examples | Default minimum role |
|---|---|---|
| observe | `system.info`, `process.list`, `service.status`, `logs.tail`, `check.http`, `check.tcp` | operator |
| operate | `service.start`, `command.run` with an operate command | operator |
| disruptive | `service.stop`, `service.restart`, `command.run` with a disruptive command | admin (and typed confirmation) |

An admin can change the minimum roles under **Settings**. No class can be set below operator. A named command's
class comes from the host's policy, not from the request.

## Emergency stop

**Settings → Engage emergency stop** halts execution across the fleet at once. New requests are refused (HTTP 423)
and queued jobs are not handed to agents. Jobs an agent already started run to their timeout. Monitoring continues.
Turning it off needs the word `resume` typed. Both changes are audited. Queued jobs expire after 10 minutes, so a
long stop does not leave a backlog that runs later.

Each host has its own kill switch: `[execution] enabled = false` in `agent.toml` (only observe actions run).

## Identities and secrets

| Secret | Stored as | Notes |
|---|---|---|
| User passwords | Argon2id hash | At least 12 characters; 5 failures lock the account for 15 minutes; sign-in is rate-limited per address |
| Sessions | random 256-bit token, hashed | `HttpOnly; SameSite=Strict` cookie (`Secure` unless on loopback); idle and absolute expiry; CSRF header on unsafe methods |
| API tokens (`opk_…`) | hash | Expire in 1–365 days; at most 20 per user; cannot create tokens; shown once |
| Enrollment tokens (`ope_…`) | BLAKE3 hash | 15 minutes, single use, one active per server |
| Agent private keys | on the host only (`agent.key`, 0600) | The control plane stores public keys |
| Control-plane job-signing key | `<data>/signing.key`, 0600 | **Back it up** ([backup-and-restore.md](backup-and-restore.md)); agents pin its public key |

Secrets are never logged and never returned after creation.

## Network exposure

- The control plane serves plain HTTP **only on loopback**. On any other address it needs its own TLS certificate
  (`--tls-cert/--tls-key`) or a declared HTTPS reverse proxy (`--behind-proxy` with an `https://` public URL).
  Otherwise it refuses to start.
- Host-header checking accepts only the public URL's host and `--allowed-hosts`.
- Responses carry a strict Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff` and `no-referrer`.
- Managed servers open no ports. Agents connect out over HTTPS.
- HTTP and TCP checks, on the control plane and on agents, refuse cloud metadata addresses (`169.254.0.0/16`,
  `100.100.100.200`, `192.0.0.192`, `fd00:ec2::/32`, in any IPv6 spelling). The guard runs where the connection is
  made, so DNS rebinding cannot bypass it. Redirects are not followed. Agent-side network checks are off unless `[network_checks] enabled =
  true`, because an agent inside a private network could be used as a pivot.

## Audit log

Admins can read the audit log under **Audit log**. It records sign-ins and failures, account and token changes,
server, enrollment and revocation events, policy and emergency-stop changes, check changes, every operate or
disruptive request (allowed or denied) and cancellations. Entries hold no passwords or tokens. In 1.0 the log is
append-only by convention: a database administrator could edit it. A tamper-evident hash chain is planned for 4.0.

## Revocation

**Revoke agent** (typed confirmation) invalidates the agent's key at once. Its next request gets `401
agent_revoked`, it exits with code 3, its queued jobs are cancelled and unused enrollment tokens are deleted. To bring
the server back, enroll a new agent. The old key is never accepted again.

## Known limits in 1.0

- One control plane; no high availability.
- Permissions are global per role. Group-scoped permissions are planned for 3.0.
- Agent key rotation needs re-enrollment. Operator-triggered rotation is planned for 3.0.
- The control-plane signing key is a file. Anyone who can read the data directory can sign jobs. Every agent still
  enforces its own policy.
- No approvals (two-person rule) yet. Planned for 2.0.
- Viewers can read every execution's output: never pass secrets as command arguments.
- Behind a proxy, bind the server to loopback or a private interface: client addresses come from
  `X-Forwarded-For`, which a direct client could spoof to evade rate limits.
- More residual risks and the 1.0 security review: [threat-model.md](threat-model.md#security-review-10).
