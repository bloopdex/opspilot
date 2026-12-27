# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

## 4.1.0 — 2026-12-27

Production readiness after 4.0: audit verification in the dashboard, a control-plane installer, the Linux install
path tested under real systemd, macOS in CI, and the fixes from a new security review. No database or protocol change.

### Added

- **Audit → Integrity** in the dashboard (admin): verify the chain now, or against an anchor noted earlier. It shows
  the records checked and the current anchor, the first broken record with its details, an anchor whose record is gone
  or differs, and when the log was last verified. A failed request says that nothing was verified.
- `GET /api/v1/audit/verify` returns `anchor_status` (`matches`, `differs`, `missing`) and `verified_at`, and records
  each verification in the audit log (`audit_verify`, outcome `ok` or `broken`).
- `packaging/install-server.sh`: installs or upgrades the control plane under systemd as its own user
  (`opspilot-server`). It never overwrites `server.env`, keeps a changed unit as `.bak`, and never starts or restarts
  the service.
- CI: ShellCheck on every script; the test suites on macOS 15 (arm64); the Linux install path under real systemd on a
  disposable runner (`scripts/test-linux-install.sh`): install 4.0.0 as it was documented, upgrade, restarts, backup,
  rollback with restore, key rotation, revocation, replacing a server's agent, uninstalling, a fresh install, and a
  failing service recovered by an automation (check, alert, incident, webhook, restart through sudo). Every release
  archive is smoke-tested before publishing (`scripts/smoke-archive.sh`).
- The CLI takes `--ca-file` (or `OPSPILOT_CA_FILE`) for a private CA; `login` keeps it.
- Timings for audit verification, backup and restore (`audit_backup_restore_durations` in the load tests), and a
  manual `bench` workflow for Linux and macOS runners ([docs/performance.md](docs/performance.md)).
- `scripts/gen-openapi.mjs` regenerates `docs/openapi.json`; uninstall steps for the control plane; troubleshooting
  for the installers and the CLI.

### Changed

- The systemd unit runs the control plane as `opspilot-server`, no longer as the agent's `opspilot` user. Upgrading
  needs a few commands ([docs/upgrading.md](docs/upgrading.md#410)).
- A check's default timeout is 10 s or the interval minus one, whichever is shorter, so `--interval 10` works alone.
- `install-agent.sh` refuses service names that are not plain unit names, checks for systemd and the binary, and says
  when it upgraded a running agent.

### Fixed

- Two audit verifications on different servers in one process refused each other (409); a verification dropped
  mid-way (client gone) could leave every later one refused until a restart.
- `backup` reported an unreadable database as missing (`no state.db`); it now names the permission problem.

### Security

- A review of 4.0.0 found two high, two low-medium and five low issues, all fixed with regression tests: the control
  plane and agent shared a user, so a compromised agent could read the signing key; an operator could change or delete
  a check behind an administrator's automation (now admin only); incident timelines showed group-scoped users events
  from other servers; the agent key on Windows was readable by local users (data directories are now owner-only on
  Windows too); scoped users could write resources outside their groups; API tokens survived a password change or
  reset; the CLI sent credentials over plain http to other machines (now refused); proxy environment variables could
  route checks past the address guard (now ignored); data directories took the default umask. Details:
  [docs/threat-model.md](docs/threat-model.md#security-review-41).

## 4.0.0 — 2026-12-27

Hardened, documented and measured: a tamper-evident audit log, backup and restore, an OpenAPI description, upgrade
tests from every release and performance baselines.

### Added

- The audit log is a hash chain (FR-61): `opspilot-server verify-audit`, `GET /api/v1/audit/verify` and
  `opspilot audit-verify` name the first record changed, inserted or removed. The head is printed at every start and
  recorded in every backup ([ADR-014](docs/adr/014-audit-chain-and-backups.md)).
- `opspilot-server backup` (online, consistent) and `restore` (checks sums, integrity, schema and the audit chain
  before writing; keeps what it replaces in `pre-restore-<time>`).
- [docs/openapi.json](docs/openapi.json): OpenAPI 3.1 for every operation of `/api/v1` and `/agent/v1`, checked against
  the routes and request types by a test.
- Upgrade tests from databases written by the released 1.0.0, 2.0.0 and 3.0.0 binaries
  (`scripts/make-upgrade-fixture.sh`).
- Performance baselines for the agent and for a control plane with 200 agents, reproducible from the repository
  ([docs/performance.md](docs/performance.md)).

### Changed

- `serve` holds `server.lock` in the data directory: a second server on the same directory refuses to start.
- Database schema 4 (automatic migration from 3, which chains the existing audit records). API v1 and agent protocol 1
  are unchanged except for `GET /audit/verify`.

### Security

- An independent review of 4.0 found two medium, one medium-low, one low-medium and four low issues, all fixed with
  tests before release: a restore failing partway could leave the data directory half-replaced; a broken audit
  record stopped every later backup; backup files were not private; the documented check against an earlier head was
  not possible (now: anchors); two restores in one second shared a directory; a file system without locks stopped the
  server; verification loaded the whole log; two documented commands were wrong. Details:
  [docs/threat-model.md](docs/threat-model.md#security-review-40).
- The 3.0 documentation of key rotation (ADR-013) is corrected: the agent drops an unconfirmed key only on
  `bad_signature`.

## 3.0.0 — 2026-12-27

Notifications, maintenance windows, correlation, group limits and agent key rotation, on the same safety model.

### Added

- **Notification channels** (admin): generic webhook, Slack, Discord and ntfy. Alert rules choose their channels;
  each channel has a minimum severity. Messages on firing and resolution (also when a rule change resolves an
  alert), queued in the alert's transaction, delivered every 5 s with retries (30 s to 4 min, 5 attempts), a test
  button and a delivery log. URLs are encrypted at rest (`secrets.key`) and shown only as `scheme://host/…`.
- **Maintenance windows** (operator): a server, a group or everything, now or later, 5 minutes to 7 days. New alerts
  are held back; automations touching a covered server are skipped unless the window allows them. Overview banner,
  `opspilot maintenance list|start|end`.
- **Correlation and health**: an alert joins an unresolved incident that shares affected resources. Resources show
  health (healthy, degraded, down, unknown), propagated along dependencies.
- **Group limits** (FR-5): an admin can limit a viewer or operator to server groups, for reading and execution.
  Out-of-scope servers answer 404; lists, the overview and reports leave them out.
- **Agent key rotation** (admin): the agent generates a new key at its next heartbeat and registers it with a request
  signed by its current key. `opspilot servers rotate-key`.
- **Minimum agent version**: older or unknown agents are flagged on the overview and the servers page.
- **Certificate expiry** on HTTPS checks: down when the certificate expires within `cert_warn_days`.
- **Reports**: availability per check, executions by outcome and class, runs, incidents with mean time to acknowledge
  and resolve, over 1–30 days; JSON, CSV and `opspilot report`.
- **Procedures and automation** (moved from 2.0): wait-for-check steps, daily schedules at a UTC time, a cooldown
  after a failed automated run.
- **Dashboard**: Channels, Maintenance and Reports pages; group limits on Users; minimum agent version in Settings;
  key rotation and the outdated badge on servers; certificate warnings on checks; health on resources.

### Changed

- `PUT /alert-rules/{id}` replaces the rule's channels with the list sent.
- The agent keeps an unconfirmed new key and switches to it if its current key is refused.
- Database schema 3 (automatic migration from 2). API v1 and agent protocol 1 are unchanged except for additions.
- `opspilot maintenance start` takes `--block-automation` (administrators) instead of `--allow-automation`.
- `GET /channels` needs the operator role; the notification log shows a group-limited user only their servers.

### Security

- An independent review of 3.0 found two high, two medium, two medium-low and two low issues, all fixed with tests before release:
  maintenance windows ignored group limits and let any operator block or unblock automations; the TLS expiry probe
  had no overall deadline; an interrupted key rotation could lock an agent out; alert rules and incident details
  ignored group limits; correlation could file a critical alert under a minor incident; a refused policy change
  could be half-saved without an audit entry; one dead channel delayed every notification. Details:
  [docs/threat-model.md](docs/threat-model.md#security-review-30).

## 2.0.0 — 2026-12-27

Procedures, approvals, automation, alerts, incidents and dependencies, on the same safety model.

### Added

- **Procedures**: named, versioned lists of typed steps (server, action, params, `when` success/failure/always,
  retries, timeout), checked when saved. Dry run shows every step, its class and impact, and whether it can start.
  Runs are recorded state machines (every start, success, retry, failure and skip with its reason) that continue
  after a control-plane restart. Cancel stops further steps.
- **Approvals**: a class (Settings) or a procedure can require a second person. The requester cannot approve;
  requests expire after one hour; approving re-checks the requester, the class and the server.
- **Automations** (admin): run one pinned procedure version on a schedule (5 min to 7 days) or when an alert rule
  fires, limited to allowed classes and `max_runs_per_hour`, never overlapping. Created disabled; enabling needs the
  name typed.
- **Alert rules**: metric above/below a threshold for a duration, check down, agent offline; one alert per rule and
  subject, with history. A rule can open an incident or add to the open one.
- **Incidents**: severity, status (open, acknowledged, resolved), a timeline of alerts, notes, executions and runs,
  affected resources.
- **Resources and dependencies**: applications, databases, caches, workers, external services and services, on
  servers and units, with acyclic "depends on" edges. Non-observe actions and runs show what they may affect before
  confirmation, and record it in the decision.
- **Dashboard**: Procedures, Runs, Approvals, Incidents, Alerts, Resources and Automations pages; overview cards for
  firing alerts, open incidents, pending approvals and running runs; impact in the review dialogs.
- **CLI**: `procedures list|show|apply|run`, `runs`, `approvals`, `incidents`, `alerts`; `status` includes alerts,
  incidents and approvals.
- **API**: the endpoints above under `/api/v1`, `GET /impact`, `incident_id` on executions.

### Changed

- `POST /executions` returns 202 with an approval when the class needs approval (off by default). `opspilot exec`
  then exits 1.
- Database schema 2 (automatic migration from 1).

### Security

- An independent review of 2.0 found two high, two medium and three low issues, all fixed with tests before
  release: an operator could trigger an admin's automation by editing its alert rule; a step timeout could re-run a
  job the agent had already taken; a crash window could queue a step twice; enabling an automation lacked server-side
  confirmation; approvals and run steps did not re-check the requester and class; a held request could follow a
  reused server id; alert rules were unbounded. Details: [docs/threat-model.md](docs/threat-model.md#security-review-20).

## 1.0.0 — 2026-12-27

First release: safe, explainable remote operations with inventory and monitoring.

### Added

- **Control plane** (`opspilot-server`): first-run setup with a one-time token; users with viewer, operator and
  admin roles; sessions with CSRF protection, lockout and rate limits; API tokens; HTTPS directly or behind a
  declared reverse proxy (plain HTTP only on loopback); SQLite state with automatic migrations.
- **Agent** (`opspilot-agent`): enrollment with a one-time token and a locally generated Ed25519 key; signed
  heartbeats every 15 s with host facts, metrics, service states and capabilities; long-poll job delivery; local
  policy file (`agent.toml`, observe-only by default, reloaded on change); signed-job verification; at-most-once
  execution ledger; spooled results resent until acknowledged; exit code 3 on revocation.
- **Actions**: `system.info`, `process.list`, `service.status/start/stop/restart` (systemd, Windows services),
  `logs.tail` (files and journald), `command.run` (host-defined argv commands with per-argument patterns, never a
  shell), `check.http`, `check.tcp`.
- **Safety**: observe/operate/disruptive classes with a configurable minimum role; typed server-name confirmation
  for disruptive actions; fleet-wide emergency stop; a stored decision text on every execution; audit log;
  revocation that cancels queued jobs.
- **Monitoring**: CPU, memory, swap, load, network, disks and uptime with history (raw 48 h, 5-minute rollups 30
  days); an overview of what needs attention; HTTP and TCP checks with availability and failure history.
- **Dashboard**: overview, servers with metric charts, enrollment and revocation, the run-action form (only what the
  agent advertises; operate actions reviewed; disruptive actions confirmed), executions with output, checks,
  users, audit log, settings (role policy, emergency stop) and API tokens. Light and dark themes; WCAG 2.1 AA
  checked with axe.
- **CLI** (`opspilot`): `login`, `logout`, `status`, `servers`, `actions`, `exec`, `executions`, `checks`, `config`,
  with `--json` and documented exit codes.
- **Packaging**: container image (non-root, distroless), Compose file with Caddy, systemd units, agent installer,
  example policy; release archives for Linux x86_64, Windows x86_64 and macOS arm64 with SHA-256 checksums.
- **Security review**: an independent review before release; its six confirmed findings (DNS rebinding in HTTP
  checks, metadata guard on agent checks, a hang on commands that leave a daemon holding their output, job-id
  validation, host command timeouts, the plain-HTTP enrollment check) are fixed, with tests
  ([docs/threat-model.md](docs/threat-model.md#security-review-10)).
- **Documentation**: installation, configuration, operations, security, threat model, agent architecture, API, CLI,
  troubleshooting, backup and restore, upgrading, development, and ADRs 001–008.
