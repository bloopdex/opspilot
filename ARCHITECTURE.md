# Architecture

OpsPilot is one Rust workspace (edition 2024, `unsafe` forbidden) and one React dashboard. The decisions behind it
are the [ADRs](docs/adr/INDEX.md). The threat analysis is [docs/threat-model.md](docs/threat-model.md).

```
                  browser ──HTTPS──┐            ┌── opspilot CLI (API token)
                                   ▼            ▼
                     ┌───────────────────────────────────────┐
                     │ opspilot-server (control plane)       │
                     │  /api/v1  (sessions, tokens, roles)   │
                     │  /agent/v1 (signed requests)          │
                     │  engine: dispatch, sweeper, checker   │
                     │  runs (2 s), alerting (15 s)          │
                     │  SQLite state.db (WAL) + signing.key  │
                     └───────────────▲───────────────────────┘
                                     │ HTTPS, agent-initiated (heartbeat, long-poll, results)
        ┌────────────────────────────┼────────────────────────────┐
        ▼                            ▼                            ▼
  opspilot-agent               opspilot-agent               opspilot-agent
  + /etc/opspilot/agent.toml   (unprivileged user, no open ports, local policy, at-most-once ledger)
```

## Crates

| Crate | Role | Key modules |
|---|---|---|
| `opspilot-core` | Shared by all three binaries | `actions` (typed catalog, validation), `policy` (agent.toml parsing and authorization), `protocol` (wire types), `sign` (Ed25519 via `ring`, message formats), `net` (the metadata-address guard and the HTTP client for checks) |
| `opspilot-server` | Control plane and dashboard host | `api/*` (HTTP handlers), `engine` (dispatch wake-ups, job sweeper, metric rollups, HTTP/TCP checker), `runs` (procedure runs, automations, approval expiry: a crash-only tick), `alerting` (alert rules, incidents, alert triggers), `graph` (resources, dependencies, impact), `store` (SQLite, migrations, audit), `controls` (emergency stop, role and approval policy), `crypto` (passwords, tokens, signing key), `config` (settings, transport rules), `web` (static dashboard) |
| `opspilot-agent` | Runs on managed servers | `main` (enroll, heartbeat thread, poll loop, job verification), `exec` (actions, argv runner, service managers, log tail), `collect` (metrics), `state` (identity, ledger, spool), `client` (HTTPS, signed requests) |
| `opspilot-cli` | The `opspilot` command | One file: commands, API client, tables, exit codes |
| `opspilot-e2e` | Tests only | Starts the built server, agent and CLI as real processes |

The core crate holds every security-relevant rule that both sides must agree on: the catalog, parameter validation,
the policy semantics and the signature formats. The control plane and the agent cannot drift apart on them.

## Request flow: one execution

1. `POST /api/v1/executions` → `api::executions::enqueue` validates (catalog), checks the agent's advertised
   capabilities, the emergency stop, the role policy and the confirmation, then stores a `queued` row with its
   decision text. Then `engine::Dispatch::wake(agent)`.
2. The agent's held `POST /agent/v1/poll` wakes, claims the oldest queued job for it (`dispatched`, with a deadline)
   and returns it signed with the control-plane key.
3. The agent verifies the job, authorizes it against `agent.toml` (`core::policy`), fsyncs the job id to its ledger,
   runs it (`agent::exec`) and spools the result.
4. `POST /agent/v1/result` records the outcome (idempotent). The dashboard polls `/executions/{id}`.
5. `engine::sweep_jobs` (every 5 s) expires queued jobs older than 10 minutes and marks dispatched jobs past their
   deadline as `lost`.

The same `enqueue` serves every path to an execution. A person's request is authorized now (`Authorized::User`); a
procedure step or a granted approval was authorized earlier (`Authorized::Earlier`), and is re-checked against the
classes, the server and the requester that authorization covered. When the approval policy applies, `enqueue` holds
the request instead of queueing it.

## Procedure runs (2.0)

`runs::tick` (every 2 s) expires undecided approvals, starts due scheduled automations, then advances each running
run from its stored state: the current step's execution, its retries, the next step and its `when` condition. Every
transition is a `run_events` row ([ADR-009](docs/adr/009-procedures-as-recorded-state-machines.md)).
`alerting::tick` (every 15 s) evaluates alert rules, opens or updates incidents with the affected resources from
`graph::impact` ([ADR-010](docs/adr/010-resource-graph-and-impact.md)), and starts alert-triggered automations.

## State

- **Control plane**: one SQLite database in WAL mode with `synchronous=FULL` and foreign keys, migrated by
  `PRAGMA user_version` ([ADR-003](docs/adr/003-sqlite-state.md)). One connection behind a mutex; queries are short.
  Password hashing runs in `spawn_blocking`. Tables: users, sessions, api_tokens, groups, servers, enrollment_tokens, metrics,
  metrics_5m, checks, check_results, executions, audit, meta; since 2.0 procedures, procedure_versions, runs,
  run_events, approvals, automations, alert_rules, alerts, incidents, incident_events, incident_resources, resources,
  dependencies.
- **Agent**: files only (identity, key, ledger, spool). See [docs/agent-architecture.md](docs/agent-architecture.md).

## Dashboard

`web/`: React 19, Vite, Tailwind 4, TanStack Query, React Router ([ADR-007](docs/adr/007-dashboard-stack.md)). It is
served by the control plane from `--web-dir` under a strict CSP. The dashboard makes no decisions: every
authorization happens on the server, and again on the agent. Pages: Overview, Servers (list, detail with metric
charts, services, run-action form), Executions, Procedures, Runs, Approvals, Incidents, Alerts, Checks, Resources,
Automations, Users, Audit log, Settings, Account.

## Tests

| Layer | Where | What it proves |
|---|---|---|
| Unit | each crate's `#[cfg(test)]` | Validation, policy, signatures, argv runner, metrics, store |
| In-process API | `opspilot-server/src/api/tests_e2e.rs` | The real router with a simulated signed agent: enrollment, replay and skew, policy and signed jobs, roles, CSRF, tokens, emergency stop, revocation, lost jobs, checks; `tests_v2.rs`: procedures, approvals, automations, alerts and incidents, restarts mid-run, the 2.0 review findings |
| Real processes | `opspilot-e2e/tests/real_processes.rs` | Built binaries: setup, enrollment, CLI login, actions with real output, refusal, control-plane and agent restarts, revocation with exit code 3 |
| Dashboard unit | `web/src/**/*.test.tsx` | API client, confirmation dialog, run-action form (advertised actions only, typed confirmation) |
| Browser | `web/e2e/workflow.spec.ts` | Playwright against a real server and agent, with axe in light and dark themes |
