# Roadmap

OpsPilot ships in four major versions. Each one is complete in itself and keeps the same safety model: typed actions,
two authorizations, no shell. Requirements (FR-n) are in [docs/product.md](docs/product.md).

## 1.0: Observe and operate safely

Inventory, monitoring, checks and single remote operations, from the dashboard and the CLI.

**Scope:** FR-1–4, FR-10–13, FR-20–22, FR-30–33, FR-60, FR-70.

**Acceptance criteria**
- [x] An admin adds a server and enrolls an agent with a one-time token. The agent reports host facts, metrics and
  services within 15 s.
- [x] Agents are online, stale, offline or revoked according to their heartbeats.
- [x] Metrics history from 1 h to 30 d. HTTP/TCP checks with up/down state and availability.
- [x] Observe, operate and disruptive actions run only when the role policy, the typed confirmation (disruptive) and
  the agent's local policy all allow them. Every request stores its decision.
- [x] No shell. Command arguments are matched against host-defined patterns and passed as single argv elements.
- [x] Signed agent requests (replay- and skew-protected) and signed jobs. Each job runs at most once. A job without a
  result is `lost`, never `succeeded`.
- [x] Emergency stop, revocation (the agent exits with code 3), audit log.
- [x] CLI with token login, `--json` and documented exit codes.
- [x] Tests: unit, in-process API, real processes, and the browser with axe. An independent security review with its findings fixed. CI on Linux and Windows. Container
  image. Release archives with checksums.

## 2.0: Procedures, automation, incidents and dependencies

**Scope:** FR-23 (alert rules), FR-34 (approvals), FR-40–42 (procedures, runs, schedules and triggers), FR-50–52
(incidents, resources and dependencies, impact analysis).

**Acceptance criteria**
- [x] Procedures: named, versioned, multi-step (target, action, params, condition, retries, timeout). Runs are recorded
  state machines that survive a control-plane restart. Dry run. Cancel.
- [x] Approvals: a policy can require a second person for a class or a procedure. The requester cannot approve.
- [x] Schedules and event triggers run procedures only under an explicit automation policy: which procedure, which
  targets, which classes, with a rate limit. Nothing automatic is enabled by default.
- [x] Alert rules (metric threshold over a duration, check down, agent offline), deduplicated, with state history.
- [x] Incidents (severity, status, timeline, affected resources), opened by hand or from an alert.
- [x] Resources (application, database, cache, worker, external, service) and dependency edges. Disruptive actions show
  the dependents that may be affected before confirmation.
- [x] Migration from 1.0 is automatic (schema 1 → 2). API v1 and agent protocol 1 stay compatible.

## 3.0: Notifications, correlation and fleet scale

**Scope:** FR-5 (group-scoped permissions), FR-14 (agent key rotation, compatibility), FR-24 (notifications,
maintenance windows), FR-53 (health propagation and correlation), TLS certificate expiry checks, reports.

**Acceptance criteria**
- [x] Notification channels (generic webhook, Slack, Discord, ntfy) with per-rule routing. Secrets stored encrypted.
- [x] Maintenance windows suppress alerts and can block automation.
- [x] Health propagates along dependencies. An incident groups correlated alerts.
- [x] Users can be limited to server groups, for both reading and execution.
- [x] Admin-triggered agent key rotation. A minimum agent version, with compatibility warnings.
- [x] Reports: availability, executions and incidents per period, exportable.
- [x] TLS certificate expiry warnings on HTTPS checks.
- [x] Moved from 2.0: wait-for-check procedure steps; daily-time schedules; a cooldown after a failed automated run.
- [x] Migration from 2.0 is automatic (schema 2 → 3). API v1 and agent protocol 1 stay compatible.

## 4.0: Hardened, documented and proven

**Scope:** FR-61 (tamper-evident audit), backup and restore commands, OpenAPI, performance baselines (NFR-3, NFR-4),
upgrade path from 1.0.

**Acceptance criteria**
- [x] `opspilot-server backup` / `restore` with integrity checks, covering the database and the signing key.
- [x] Audit log with a hash chain and a `verify` command.
- [x] An OpenAPI description of `/api/v1`, checked against the implementation in CI.
- [x] Measured baselines: agent idle footprint, and a control plane handling 200 simulated agents with p95 API latency
  recorded. Benchmarks reproducible from the repository ([docs/performance.md](docs/performance.md)).
- [x] Upgrade tests from 1.0, 2.0 and 3.0 databases to 4.0 (written by the released binaries).
- [x] A security review of every release-blocking finding, recorded in docs.

## 4.1: Production readiness (maintenance)

A minor release after 4.0, with no new scope: what running 4.0 in production needs. No database or protocol change.

- [x] Audit verification in the dashboard (verify, verify against an anchor, the first broken record, last verified).
- [x] A control-plane installer; the Linux install, upgrade, rollback, revocation, replacement and uninstall paths
  tested under real systemd in CI; release archives smoke-tested before publishing.
- [x] macOS (arm64) in CI; ShellCheck on every script.
- [x] A new security review of 4.0.0, its findings fixed with regression tests.
- [x] Audit, backup and restore timings; Linux and macOS baselines from hosted runners.

## Not planned

Configuration management (use Ansible or Salt), log aggregation (use Loki or Elastic), metrics at Prometheus scale,
container orchestration, remote shells.
