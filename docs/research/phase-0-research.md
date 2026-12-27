# Phase 0 — Research and Product Definition

Status: done (2026-12-27). This record is the evidence behind the product model, the architecture and the first ADRs.

Sources: the projects' own public documentation and source code as known to the author at the time of writing. Claims
about other products describe their documented default behaviour; none was benchmarked here. Where a claim matters
to a decision, the decision's ADR names it.

## 1. The problem

A solo developer or a small team running a handful of VPSes (the BloopLab owner runs the HesabPro VPS, the ThornWA
stack and several side projects) operates them through:

- SSH sessions, one per server, with commands typed from memory or copied from a notes file;
- a monitoring tool (often Uptime Kuma or Netdata) that says *something* is wrong but cannot act;
- shell scripts on each host, invoked by hand, with no record of who ran what, when, with which result;
- a mental model of which application depends on which database, which exists nowhere.

Consequences observed in practice:

1. **No record.** After an incident nobody can say which commands were run, in which order, with what output.
2. **Unsafe access.** Recovery needs a root shell; a root shell can do anything. The operator who only needed to
   restart one service holds the keys to the whole machine.
3. **Recovery is not repeatable.** The same recovery is improvised differently each time.
4. **Impact is guessed.** Restarting a shared PostgreSQL takes down three applications; the operator remembers two.
5. **Fragmentation.** Health lives in one tool, execution in another (a terminal), history nowhere.

## 2. Existing tools

| Tool | Model | Remote execution | What it lacks for this problem |
|---|---|---|---|
| **Nagios Core** | Central scheduler runs check plugins; NRPE/NCPA agents run checks on hosts | Event handlers run scripts on state change; no operator actions with history | Checks only; configuration in text object files; no execution model, no dependency impact for actions (host/service dependencies exist only to suppress notifications) |
| **Zabbix** | Server + agent (passive and active modes), PSK or certificate TLS | `system.run` exists but is denied by default (`AllowKey`/`DenyKey`); "scripts" run on agent or server | Remote commands are raw shell strings once allowed; no typed parameters, no multi-step procedures with approvals; heavy setup (database, frontend, server) |
| **Netdata** | Per-node agent with high-resolution metrics and its own dashboard; optional cloud | None (observability only) | Visibility without action |
| **Uptime Kuma** | Single process, polls HTTP/TCP/DNS endpoints, notifications | None | External view only; no host metrics, no actions |
| **Prometheus + Alertmanager + Grafana** | Pull-based scraping of exporters, PromQL, alert routing, dashboards | None | Three systems to run; excellent telemetry, no operations |
| **Checkmk** | Agent output pulled by the server (TLS registration via the agent controller) | Limited (agent plugins, "bakery") | Monitoring-centric; actions are an afterthought |
| **Cockpit** | Per-host web console over the host's own login (PAM), systemd integration | Full: terminal, services, logs | One host at a time; access = the user's full shell rights; no central history or procedures |
| **Rundeck** | Central job runner, node executors over SSH, ACL policy files | Yes: jobs with steps, options, schedules | SSH keys with broad rights on every node; jobs are shell steps; no monitoring, no dependency model; JVM stack |
| **Ansible / AWX / Semaphore** | Agentless push over SSH, idempotent modules, playbooks; AWX/Semaphore add UI, schedules and RBAC | Yes, very powerful | Configuration management, not live operations: no health, no incidents, no impact view; the controller holds SSH keys that can do anything |
| **Portainer** | Server + agent for Docker/Kubernetes | Container lifecycle | Containers only |
| **SaltStack** | Master/minion over ZeroMQ, key acceptance | Yes (`cmd.run`, states), event reactor | Remote execution is effectively root shell; steep model; reactor automation is powerful and opaque |
| **StackStorm** | Event → rule → action workflows | Yes (actions, workflows) | Heavy (MongoDB, RabbitMQ, many services); no built-in monitoring or host agent model |

### Observations that drive the design

- **O1. Execution and observation are always split.** The tools that see the problem cannot act; the tools that act
  cannot see. An operator crosses that gap by hand.
- **O2. Remote execution is almost always "a shell".** Zabbix `system.run`, Salt `cmd.run`, Rundeck command steps,
  Ansible `shell:`. Once enabled, the controller can run anything. Zabbix's deny-by-default is the right instinct;
  the allow-list is still a shell pattern, not a typed capability.
- **O3. The managed host never gets a vote.** In every push model (SSH, Salt) the controller decides alone. A
  compromised controller owns every host. Only agent-side allow-lists (Zabbix `AllowKey`, NRPE's `allowed_hosts`
  and fixed commands) let the host refuse.
- **O4. Dependency knowledge is used to suppress alerts, never to warn before an action.** Nagios and Zabbix model
  dependencies so a down router does not page for every host behind it. Nobody uses the same graph to say "this
  restart affects three applications" *before* the restart.
- **O5. Automation is either absent or opaque.** Event-driven remediation (Salt reactor, StackStorm rules) runs
  without a human-readable explanation of *why* it ran and *what it was allowed to do*.

## 3. The gap and the product position

**OpsPilot: safe, explainable, dependency-aware operational execution, with enough monitoring to know when to act.**

1. **Typed capabilities instead of shells.** An operation is a named action with typed, validated parameters
   (`service.restart {unit}`, `logs.tail {source, lines}`, `command.run {name, params}`), never a command string.
2. **Two-key authorization.** The control plane authorizes the operator (role, policy, approval). The agent
   authorizes again against its own local policy file, which the control plane cannot change. A compromised control
   plane is limited to what each host's owner allowed.
3. **Every execution is a record**: who/which policy, what, where, why (procedure, incident), outcome, output,
   duration, signed and replay-protected.
4. **Dependency-aware actions.** The same resource graph that explains an incident warns before a disruptive
   action and states which edges are configured, observed or inferred.
5. **Procedures as explainable state machines**: each step's decision (ran, skipped because, retried because,
   waited for) is recorded and shown.

Monitoring is deliberately "enough to act": host metrics, service state, HTTP/TCP checks, thresholds, history.
OpsPilot is not a time-series database and does not compete with Prometheus.

**Anti-clone check (SoT §5).** It is not "another Nagios" (monitoring is a supporting feature), not "another
Ansible" (no configuration management, no idempotent state convergence), not "another Rundeck" (no SSH, no shell
steps). The combination of agent-enforced typed capabilities, execution records and dependency-aware impact is not
offered by any of the tools above. Verdict: passes.

## 4. Personas

- **P1 — Solo operator (primary).** Runs 2–20 Linux servers for own products and clients. Wants one place to see
  health and safely do the usual recoveries without opening SSH. Values: low setup cost, trust, history.
- **P2 — Small team lead.** 2–8 people share production. Wants juniors to restart a service without root, and a
  record of who did what. Values: roles, approvals, audit.
- **P3 — On-call responder.** Woken at night. Needs: what is broken, what depends on it, what is safe to do, a
  procedure that does the right steps in order.

## 5. Core workflows

1. **W1 Enroll a server.** Admin creates a server record → gets a one-time enrollment token (15 min) → runs the
   install script on the host → agent generates its key, enrolls, starts heartbeats → dashboard shows it online.
2. **W2 See health.** Overview answers: which servers are unhealthy, which checks fail, what is running now,
   what failed recently.
3. **W3 Run an operation.** Operator picks a server and an action the agent advertises → parameters validated
   → policy decides: allowed / needs approval / denied (with the reason) → impact warning if dependents exist →
   job signed and queued → agent pulls, verifies, checks its local policy, executes with timeout → result recorded.
4. **W4 Run a procedure** (v2). A multi-step recovery runs as a recorded state machine; disruptive steps need
   approval; each step's decision is explained.
5. **W5 Investigate an incident** (v2). Alerts open an incident; its timeline holds alerts, executions, notes;
   the dependency view shows the blast radius.
6. **W6 Emergency stop.** One switch halts all execution fleet-wide; revoking an agent cuts it off immediately.

## 6. Feature prioritization

MoSCoW per major version (refined in ROADMAP.md):

- **v1.0 Must:** accounts and roles, API tokens, inventory (servers, groups, labels), secure enrollment, signed
  agent protocol with replay protection, heartbeats and connectivity state, host metrics and history,
  HTTP/TCP checks, typed actions with agent-side policy, execution history with output, audit log,
  emergency stop, agent revocation, dashboard, CLI, install docs, CI, release artifacts.
- **v2.0 Must:** procedures (multi-step, conditions, retries, timeouts, dry-run, approvals), schedules, event
  triggers with explicit automation policy, alert rules, incidents, resource dependency model with impact warnings.
- **v3.0 Should:** notification channels, maintenance windows, health propagation, incident correlation, agent
  fleet management (credential rotation, version compatibility, stale agents), group-scoped permissions, reports.
- **v4.0 Should:** upgrade path 1→4 proven, backup/restore command, audit-log hash chain, OpenAPI description,
  performance baselines, hardening review.
- **Won't (any version):** arbitrary shell, SSH-based execution, configuration management, a metrics TSDB, log
  aggregation/search, Kubernetes management, AI features.

## 7. Engineering feasibility

- The owner's ecosystem already ships a hardened single-binary Rust server with SQLite state, sessions, CSRF,
  sealed secrets, rate limits and a React dashboard (Weftcheck 2.0+). OpsPilot reuses that design and code,
  which removes the largest foundation risk.
- The hard parts are new: the signed agent protocol, agent-side policy enforcement, the job lifecycle across
  disconnects, the procedure state machine and the dependency graph. Each is bounded and testable in-process.
- Constraint found while inspecting the environment: the development machine is Windows 11 without Docker or
  WSL. The agent therefore uses a cross-platform metrics library and abstracts service management, so the full
  control-plane ↔ agent path is exercised locally with real processes; Linux-specific paths (systemd,
  journald) run in CI on Ubuntu runners.

## 8. Evaluation (SoT §18)

| Dimension | Score | Reason |
|---|---|---|
| Novelty | 6 | Components exist separately; the agent-enforced capability model plus impact-aware execution is uncovered |
| Usefulness | 8 | The owner operates several VPSes today and recovers them over SSH |
| Engineering depth | 8 | Authenticated agent protocol, replay protection, job lifecycle under failure, workflow state machine, graph impact analysis |
| Learning value | 8 | Protocol security, distributed failure handling, workflow engines |
| Reusability | 7 | Agent channel reusable by future tools; Vaultline backup/restore rehearsals become procedures |
| Difficulty | 8 | Security boundary and failure semantics are hard to get right |
| Feasibility | 6 | Large scope for one developer; mitigated by the narrowed position and the Weftcheck foundation |
| Long-term potential | 8 | Procedures, integrations, fleet features can evolve for years |
| Open-source potential | 7 | Self-hosters want safe ops without Ansible+Grafana+Rundeck |
| Ecosystem value | 8 | Can trigger Vaultline verification, report to DeployScore, consume EnvFP drift |
| **Average** | **7.4** | |

Gate: average ≥ 6.5 ✓, Usefulness ≥ 7 ✓, Feasibility ≥ 6 ✓ (thin margin, recorded). **Verdict: BUILD — narrowed**
to the position in §3.

## 9. Technology comparison (summary; decisions in ADRs)

| Area | Options considered | Chosen | ADR |
|---|---|---|---|
| Language (server, agent, CLI) | Go, Rust, TypeScript/Node, JVM | Rust | ADR-002 |
| State | PostgreSQL, SQLite, embedded KV | SQLite (WAL) | ADR-003 |
| Agent transport | SSH push, gRPC streams, WebSocket, MQTT broker, HTTPS pull | HTTPS, agent-initiated long-poll | ADR-004 |
| Agent identity | shared secret, mTLS client certs, per-agent Ed25519 keys + signed requests | Ed25519 per agent, signed requests and signed jobs | ADR-005 |
| Execution model | shell strings, allow-listed patterns, typed capability catalog | typed catalog + agent policy file | ADR-006 |
| Frontend | server-rendered HTML, React SPA | React + Vite + Tailwind (same stack as Weftcheck) | ADR-007 |
| Metrics | Prometheus scrape, OpenTelemetry, own sampler | own sampler (sysinfo) into SQLite with downsampling | ADR-008 |

## 10. Initial domain model

```
User ─(role)─> Role {viewer < operator < admin}
ApiToken ─> User
Server {name, labels, group, status} ─1:1─ Agent {public key, version, capabilities, last_seen, revoked}
Group {name} ─< Server
EnrollmentToken {server, hash, expires, used}
MetricSample {server, at, cpu, mem, disk[], net, load, uptime}
Check {kind http|tcp, target, interval, expect} ─< CheckResult
Execution {action, params, server, requested_by, policy decision, status, output, exit, timings}
AuditEvent {actor, action, target, outcome, detail}
-- v2 --
Procedure {name, version, steps[]} ─< ProcedureRun ─< StepRun
Resource {kind app|db|cache|worker|external|service, server?} ─< Dependency {from, to, source configured|observed|inferred}
AlertRule ─< Alert ─> Incident ─< TimelineEntry
Schedule / Trigger ─> Procedure
```
