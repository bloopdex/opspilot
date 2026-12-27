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

## Approvals (2.0)

Under **Settings**, an admin can require a second person's approval for a class, and a procedure can require it for
every run. A held request runs nothing until a different user with the required role approves it. The requester can
withdraw it but never approve it. A request not decided within one hour is rejected. Approving runs the request at
once, with the role and confirmation checks of the original request recorded in its decision text. Approving
re-checks the requester's account and role, the class and the server name: a request whose requester was disabled,
or whose server was deleted, does not run.

## Procedures and automation (2.0)

- **Procedures** are versioned lists of typed steps. Saving one validates every step against the catalog and the
  servers. Creating, changing and deleting procedures needs the admin role.
- **A run** needs the role of the procedure's highest class, and the procedure's name typed when a step is
  disruptive. That authority is recorded at start, with the classes it covers. Each step is checked again when it
  is queued: the catalog, the agent's advertised capabilities, the emergency stop, a class no higher than the start
  covered (a host can re-declare a named command), and the starter's current account and role (disabled or demoted
  → the step is refused). The agent's local policy applies when it runs. A run snapshots its steps: editing the
  procedure never changes a running run. A step's `timeout_secs` only withdraws a job no agent has taken; a taken
  job runs to its own end, so a retry never runs alongside it.
- **Automations** (admin only) are the only way anything starts without a person: one procedure pinned to a version,
  the classes it may run, at most `max_runs_per_hour` runs (1–60), never two runs at once. They are created disabled;
  enabling one needs its name typed. An automation whose procedure contains a class it does not allow refuses to
  start, with the reason recorded.
- **Alert rules** can be created and edited by operators, except a rule that an automation uses: changing or
  deleting that one needs the admin role, because it decides when the automation runs. At most 500 rules.
- **Impact**: before a non-observe action or run, the dashboard and the CLI show the resources that may be affected
  (from the resource graph). The decision text records it. Impact informs; it never allows or refuses.

## Emergency stop

**Settings → Engage emergency stop** halts execution across the fleet at once. New requests are refused (HTTP 423)
and queued jobs are not handed to agents. Jobs an agent already started run to their timeout. Monitoring continues.
Turning it off needs the word `resume` typed. Both changes are audited. Queued jobs expire after 10 minutes, so a
long stop does not leave a backlog that runs later.

During a stop, procedure steps cannot be queued: each such step fails (or retries) with the reason, and automations
start nothing.

Each host has its own kill switch: `[execution] enabled = false` in `agent.toml` (only observe actions run).

## Identities and secrets

| Secret | Stored as | Notes |
|---|---|---|
| User passwords | Argon2id hash | At least 12 characters; 5 failures lock the account for 15 minutes; sign-in is rate-limited per address |
| Sessions | random 256-bit token, hashed | `HttpOnly; SameSite=Strict` cookie (`Secure` unless on loopback); idle and absolute expiry; CSRF header on unsafe methods |
| API tokens (`opk_…`) | hash | Expire in 1–365 days; at most 20 per user; cannot create tokens; shown once; end when the user's password changes or is reset (4.1) |
| Enrollment tokens (`ope_…`) | BLAKE3 hash | 15 minutes, single use, one active per server |
| Agent private keys | on the host only (`agent.key`, 0600; the state directory 0700, or an owner-only ACL on Windows, 4.1) | The control plane stores public keys |
| Control-plane job-signing key | `<data>/signing.key`, 0600 | **Back it up** ([backup-and-restore.md](backup-and-restore.md)); agents pin its public key |
| Notification channel URLs (3.0) | ChaCha20-Poly1305 with `<data>/secrets.key` (0600), random nonce each | Shown only as `scheme://host/…`; admin-only; **back up `secrets.key`** or re-enter URLs after a restore ([ADR-011](adr/011-notifications-and-sealed-secrets.md)) |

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
  made, so DNS rebinding cannot bypass it. Redirects are not followed, and proxy variables are ignored (4.1). Agent-side network checks are off unless `[network_checks] enabled =
  true`, because an agent inside a private network could be used as a pivot.

## Group limits (3.0)

An admin can limit a viewer or operator to servers in chosen groups ([ADR-012](adr/012-group-scoped-users.md)).
Every server-bound query filters by the limit, and servers outside it answer 404, like servers that do not exist.
A limited user can start a procedure only if every step's server is within the limit, and sees and decides only the
approvals and runs they requested. Removing every group leaves the user with no server, never with all of them.
Checks, incidents, resources, procedures and alert rules remain fleet-wide records, but a limited user changes only
resources on their servers, and sees only their servers' events in an incident's timeline (4.1).

## Agent key rotation (3.0)

**Rotate agent key** (admin) asks the agent to generate a new key; the agent registers the public half in a request
signed with its current key, and only while a rotation was requested ([ADR-013](adr/013-agent-key-rotation.md)).
The private key never leaves the host. If the host may be compromised, revoke and re-enroll instead: whoever holds
the old key could answer the rotation first.

## Notifications (3.0)

Alert messages go to the channels an alert rule routes to, through the same guarded HTTP client as checks (cloud
metadata addresses refused, no redirects, 10 s timeout). They carry the alert's rule, subject, severity, message and
a link to the dashboard: nothing from execution output. Discord mentions are disabled; ntfy headers are kept to one
line. Messages are delivered at least once: a crash between sending and recording can repeat one.

## Audit log

Admins can read the audit log under **Audit log**. It records sign-ins and failures, account and token changes,
server, enrollment and revocation events, policy and emergency-stop changes, check changes, every operate or
disruptive request (allowed or denied) and cancellations. Entries hold no passwords or tokens.

Since 4.0 the log is a hash chain ([ADR-014](adr/014-audit-chain-and-backups.md)): `opspilot-server verify-audit`, `GET
/audit/verify`, `opspilot audit-verify` or **Verify now** on the Audit page (4.1) names the first record changed,
inserted or removed, and checks an anchor noted earlier. Each verification is itself recorded (`audit_verify`). The chain has no key, so
someone who can write `state.db` could rebuild it; the head the server prints at every start (keep the service log)
and the one in each backup manifest show that.

## Revocation

**Revoke agent** (typed confirmation) invalidates the agent's key at once. Its next request gets `401
agent_revoked`, it exits with code 3, its queued jobs are cancelled and unused enrollment tokens are deleted. To bring
the server back, enroll a new agent. The old key is never accepted again.

## Users and processes on a host

The control plane runs as `opspilot-server`, agents as `opspilot` (4.1; before, both were `opspilot`). An agent on
the control plane's host therefore cannot read its data directory. Never run them as the same user, or as root.

## Known limits

- One control plane; no high availability.
- Group limits (3.0) cover servers and what runs on them; checks, incidents, resources, procedures and alert rules are
  readable by every user.
- The control-plane signing key is a file. Anyone who can read the data directory can sign jobs. Every agent still
  enforces its own policy.
- A procedure step names its server by name. Renaming servers (admin) changes where later steps of a running run,
  and automations pinned to a version, send their actions.
- Viewers can read every execution's output: never pass secrets as command arguments.
- Behind a proxy, bind the server to loopback or a private interface: client addresses come from
  `X-Forwarded-For`, which a direct client could spoof to evade rate limits.
- More residual risks and the 1.0 security review: [threat-model.md](threat-model.md#security-review-10).
