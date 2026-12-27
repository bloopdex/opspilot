# HTTP API v1

The dashboard and the CLI use the same JSON API under `/api/v1`. Agents use a separate signed protocol under
`/agent/v1` ([agent-architecture.md](agent-architecture.md)). [openapi.json](openapi.json) (OpenAPI 3.1, 4.0) describes
every operation, its role and its request body; a test keeps it in step with the server's routes and request types.

## Conventions

- **Authentication**: either the session cookie `opspilot_session` (from `POST /auth/login`) plus the header
  `X-CSRF-Token: <csrf_token from /auth/me>` on every non-GET request, or `Authorization: Bearer opk_…` (an API token,
  no CSRF needed).
- **Errors**: a status code with `{"error": {"code": "…", "message": "…"}}`. Codes used: `bad_request` (400),
  `unauthorized` (401), `forbidden` (403), `not_found` (404), `conflict` / `not_allowed_by_agent` (409),
  `confirmation_required` (428), `invalid` (422), `emergency_stop` (423), `rate_limited` (429).
- **Confirmation**: destructive requests take `"confirm": "<exact name>"`. Without it they return 428.
- **Paging**: lists that can grow (`/executions`, `/audit`) take `limit` (default 50, max 200) and `cursor`, and
  return `{"items": [...], "next_cursor": <id or null>}`.
- **Times** are RFC 3339 UTC strings. Metric points use Unix seconds (`t`).
- **Rate limits**: 1200 requests per minute per address; sign-in and setup 10 per 5 minutes per address; executions 60
  per minute per user.

## Endpoints

### Health (no authentication)

| Method | Path | Response |
|---|---|---|
| GET | `/healthz` | `ok` while the process runs |
| GET | `/readyz` | `ready` when the database answers, else 503 |

### Access

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/setup` | none | `{"needed": bool}` |
| POST | `/setup` | none | `{token, username, password}`: creates the first admin once |
| POST | `/auth/login` | none | `{username, password}` → `{user, csrf_token}` and the session cookie |
| POST | `/auth/logout` | any | |
| GET | `/auth/me` | any | `{user, csrf_token}` |
| POST | `/auth/password` | any | `{current_password, new_password}`; ends other sessions |
| GET, POST | `/users` | admin | create: `{username, role, password}` |
| PATCH | `/users/{id}` | admin | `{role?, disabled?, unlock?, groups?}`. `groups` (3.0): a list of group ids limits the user to servers in those groups (an empty list: no server); `null` lifts the limit. Admins are never limited |
| POST | `/users/{id}/password` | admin | `{password}`; forces a change at next sign-in |
| GET, POST | `/tokens` | any (session) | create: `{name, expires_in_days?}` → `{id, name, token, expires_at}` (token shown once) |
| DELETE | `/tokens/{id}` | owner | |

### Inventory

| Method | Path | Role | Notes |
|---|---|---|---|
| GET, POST | `/groups` | viewer / admin | `{name}` |
| PATCH, DELETE | `/groups/{id}` | admin | delete: `{confirm}` |
| GET | `/servers?q=&group_id=` | viewer | agent status, latest metrics, failed services count |
| POST | `/servers` | admin | `{name, description?, group_id?, labels?}` |
| GET | `/servers/{id}` | viewer | adds `capabilities` and `services` |
| PATCH | `/servers/{id}` | admin | `group_id: null` clears the group |
| DELETE | `/servers/{id}` | admin | `{confirm: name}` |
| POST | `/servers/{id}/enrollment` | admin | → `{token, expires_at, control_plane_url, command}` |
| POST | `/servers/{id}/revoke` | admin | `{confirm: name}` |
| POST | `/servers/{id}/rotate-key` | admin | 3.0: the agent replaces its key at its next heartbeat; 409 without an active agent. `agent.key_rotation_requested_at` and `agent.key_rotated_at` show progress |
| GET | `/servers/{id}/metrics?range=1h\|6h\|24h\|7d\|30d` | viewer | `{bucket_secs, points: [{t, cpu, cpu_max, mem_pct, load1, net_rx, net_tx, disk_pct, …}]}` |

### Executions

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/actions` | viewer | the catalog: name, class, summary, timeout, typed params |
| POST | `/executions` | operator | `{server_id, action, params, reason?, confirm?}` → 201 with the execution |
| GET | `/executions?server_id=&status=&action=&requested_by=` | viewer | paged |
| GET | `/executions/{id}` | viewer | adds `stdout`, `stderr`, `data` |
| POST | `/executions/{id}/cancel` | operator | queued only; else 409 |

An execution: `{id, job_id, server: {id, name}, action, params, class, summary, status, requested_by, reason,
decision, timeout_secs, created_at, dispatched_at, started_at, finished_at, exit_code, error, truncated,
cancelled_by, expires_at, duration_ms}`. Statuses are listed in
[agent-architecture.md](agent-architecture.md#states-control-plane).

Example:

```sh
curl -sS -H "Authorization: Bearer $OPSPILOT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"server_id": 3, "action": "service.restart", "params": {"unit": "nginx.service"}, "confirm": "web-01", "reason": "stuck workers"}' \
  https://ops.example.org/api/v1/executions
```

Since 2.0, `POST /executions` also takes `incident_id`. If the class needs a second person's approval
(`/system/policy`), it returns **202** with `{"approval": {…}}` instead of an execution; nothing runs until another
user approves. Executions carry `run_id` and `incident_id`.

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/impact?server_id=&action=&unit=` | viewer | `{items: [{id, name, kind, why, direct}]}`: what the action may affect, from the resource graph (empty for observe actions) |

### Procedures, runs and approvals (2.0)

| Method | Path | Role | Notes |
|---|---|---|---|
| GET, POST | `/procedures` | viewer / admin | create: `{name, description?, requires_approval?, steps}` |
| GET | `/procedures/{id}?version=` | viewer | a version's steps, its versions, the automations pinned to it |
| PUT | `/procedures/{id}` | admin | `{description?, requires_approval?, steps}`: saves a new version |
| DELETE | `/procedures/{id}` | admin | `{confirm: name}` |
| POST | `/procedures/{id}/runs` | viewer (dry run) / operator | `{dry_run?, reason?, confirm?, incident_id?}`: dry run → 200 with the plan; start → 201 with the run, or 202 `{run, approval}` when held |
| GET | `/runs?procedure_id=&status=` | viewer | paged |
| GET | `/runs/{id}` | viewer | adds `steps`, `events` and `executions` |
| POST | `/runs/{id}/cancel` | operator | pending or running; the step in flight finishes, no further step starts |
| GET | `/approvals?status=` | viewer | paged; `status=pending` for the queue |
| POST | `/approvals/{id}/approve`, `/approvals/{id}/reject` | the required role | `{note?}`. The requester cannot approve their own request; the requester or an approver can reject it. 409 when no longer pending or expired (1 h) |

A step: `{name, server, action, params, when?: success|failure|always, retries?: 0–5, retry_delay_secs?: 1–3600,
timeout_secs?: 10–3600}`, or since 3.0 a wait step `{name, wait_for_check, timeout_secs?, when?}` that waits until the
named check is up (default 300 s) and fails after its timeout. Saving checks every step against the action catalog,
the servers and the checks. A run needs the role
of its highest class and, when a step is disruptive, `confirm` with the procedure's name.

### Automations (2.0)

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/automations`, `/automations/{id}` | viewer | |
| POST | `/automations` | admin | `{name, procedure_id, version?, trigger: schedule\|alert, interval_minutes? (5–10080), daily_at? ("HH:MM" UTC, 3.0), alert_rule_id?, allowed_classes?, max_runs_per_hour? (1–60, default 4), cooldown_minutes? (0–1440, 3.0), enabled?, confirm?}`; a schedule has exactly one of `interval_minutes` and `daily_at`; created disabled unless `enabled` is sent with `confirm: name` |
| PUT | `/automations/{id}` | admin | any of the fields above and `enabled`; enabling needs `{confirm: name}` |

Since 3.0, an automation is skipped (and `last_result` says why) during a maintenance window that blocks automation
on any of its steps' servers, and for `cooldown_minutes` after one of its runs failed (`cooldown_until`, shown only
while it lasts).
| DELETE | `/automations/{id}` | admin | |

### Alerts, incidents and resources (2.0)

| Method | Path | Role | Notes |
|---|---|---|---|
| GET, POST | `/alert-rules` | viewer / operator | `{name, kind: metric\|check\|agent_offline, server_id?, metric?, op?, threshold?, for_secs?, check_id?, severity, open_incident?, enabled?, channels?}`; `channels` (3.0): up to 20 channel ids |
| PUT, DELETE | `/alert-rules/{id}` | operator | a change resolves the rule's firing alerts (and tells their channels). PUT replaces `channels`: send the list every time |
| GET | `/alerts?status=firing&rule_id=` | viewer | paged |
| GET, POST | `/incidents?status=active` | viewer / operator | create: `{title, severity: minor\|major\|critical, summary?, resource_ids?}` |
| GET | `/incidents/{id}` | viewer | adds `events` (timeline), `resources`, `alerts`, `executions`, `runs` |
| POST | `/incidents/{id}/status` | operator | `{status: open\|acknowledged\|resolved}` |
| POST | `/incidents/{id}/notes` | operator | `{message}` |
| GET, POST | `/resources` | viewer / operator | `{name, kind: application\|database\|cache\|worker\|external\|service, server_id?, unit?, description?}`; list includes `depends_on` and since 3.0 `health: {status: healthy\|degraded\|down\|unknown, reason}` |
| PUT, DELETE | `/resources/{id}` | operator | |
| POST, DELETE | `/dependencies` | operator | `{resource_id, depends_on}`; a dependency that would make a cycle returns 422 |

### Checks

| Method | Path | Role | Notes |
|---|---|---|---|
| GET, POST | `/checks` | viewer / operator | `{name, kind: http\|tcp, target, expect_status?, body_contains?, interval_secs? (10–86400, default 60), timeout_secs? (1–60, under the interval; default 10, or interval − 1 when that is shorter), enabled?, server_id?, cert_warn_days?}`; `cert_warn_days` (3.0, https:// targets, 1–365; 0 on PATCH turns it off): down when the certificate expires within that many days. Checks show `cert_expires_at` |
| GET, PATCH | `/checks/{id}` | viewer / operator | |
| DELETE | `/checks/{id}` | operator | `{confirm: name}` |
| POST | `/checks/{id}/run` | operator | run at the next tick (202) |
| GET | `/checks/{id}/results?range=` | viewer | `{points, recent_failures, availability_pct}` |

### System

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/overview` | viewer | server counts by status, attention reasons, checks, active and failed executions, emergency stop; since 2.0 `alerts`, `incidents`, `pending_approvals`, `running_runs`; since 3.0 `maintenance` (active windows) |
| GET | `/audit?actor=&action=` | admin | paged |
| GET | `/audit/verify?anchor=<id>:<hash>` | admin | 4.0: recomputes the audit hash chain: `{intact, records, last_id, head, anchor, anchor_matches, anchor_status, broken_at, reason, verified_at}`. Note `anchor` elsewhere and pass it later: a removal at the end, or a chain rebuilt after an edit, only shows there. `anchor_status` (4.1): `matches`, `differs` (the record has another hash), `missing` (no such record any more) or null. One verification at a time (409). Each verification is recorded as `audit_verify` (4.1) |
| GET | `/system/info` | viewer | version, protocol range, schema version, transport, uptime, emergency stop, control-plane public key |
| GET, PUT | `/system/policy` | viewer / admin | `{"required_role": {"observe": "operator", "operate": "operator", "disruptive": "admin"}, "approval": {"observe": false, "operate": false, "disruptive": false}, "min_agent_version": null}` (`approval` since 2.0; `min_agent_version` since 3.0: `major.minor.patch`, `""` removes it. Older or unknown agents get `agent.outdated: true` and an overview attention reason; they keep working) |
| POST | `/system/emergency-stop` | admin | `{enabled: bool, reason?}` |

### Notifications, maintenance and reports (3.0)

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/channels` | operator | `{id, name, kind, url_hint, min_severity, enabled, rules, last_sent_at, failed_last_day}`. The URL itself is never returned |
| POST | `/channels` | admin | `{name, kind: webhook\|slack\|discord\|ntfy, url, min_severity?: minor\|major\|critical, enabled?}`; `url` is http(s) with a host, at most 2000 characters, stored encrypted |
| PUT, DELETE | `/channels/{id}` | admin | PUT: `{url?, min_severity?, enabled?}` (name and kind are fixed) |
| POST | `/channels/{id}/test` | admin | queues a test message (202); at most 10 a minute |
| GET | `/notifications` | operator | the last 100 deliveries: `{id, channel, alert_id, event: firing\|resolved\|test, status: pending\|sent\|failed, attempts, error, created_at, sent_at}` |
| GET, POST | `/maintenance` | viewer / operator | create: `{name, server_id? \| group_id? (neither: everything), starts_at? (Unix seconds, default now, ≤ 90 days ahead), duration_minutes (5–10080), block_automation? (default true for an administrator; only an administrator may set it), reason?}` → 201 `{id}`. A window on every server needs an administrator; a group-limited user names one of their servers or groups. List: windows not ended more than 7 days ago, with `state: scheduled\|active\|ended` |
| DELETE | `/maintenance/{id}` | operator | its creator or an administrator: ends an active window now, removes a scheduled one |
| GET | `/reports?days=1–30&format=json\|csv` | viewer | availability per check, executions by status and class, runs by status, incidents opened and resolved with mean times to acknowledge and resolve (`mtta_secs`, `mttr_secs`). CSV: `section,item,metric,value`, every field quoted, a leading `= + - @` prefixed with `'` |

Webhook channels receive the JSON payload `{event, alert, rule, subject, severity, message, value, incident, at,
link}`; Slack gets `{text}`, Discord `{content}` with mentions disabled, ntfy a text body with `Title`, `Priority` and
`Tags` headers.

Users limited to server groups (3.0) get 404 for servers outside their groups and everything bound to them
(executions, metrics, impact), and lists, counts, the overview and reports leave them out. Checks, incidents,
resources, procedures and alert rules are fleet-wide records and stay visible.

## Compatibility

`/api/v1` changes only by adding fields and endpoints within a major version. Removing or renaming anything needs a
new major version, announced in [CHANGELOG.md](../CHANGELOG.md) and [upgrading.md](upgrading.md).
