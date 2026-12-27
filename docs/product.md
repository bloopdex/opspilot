# Product requirements

Position (ADR-001): safe, explainable, dependency-aware operational execution, with enough monitoring to know when
to act. Personas and workflows: `docs/research/phase-0-research.md` §4–5.

## Functional requirements

IDs are referenced from tests and the roadmap. The version that delivers each requirement is in brackets.

### Access
- **FR-1** [1.0] First-run setup with a one-time token printed by the server; the first account is an admin.
- **FR-2** [1.0] Sign-in with username/password; sessions with idle and absolute expiry; sign-out.
- **FR-3** [1.0] Roles viewer < operator < admin; admin manages users (create, role, disable, reset password).
- **FR-4** [1.0] Personal API tokens (Bearer) with expiry, for the CLI; revocable; shown once.
- **FR-5** [3.0] Group-scoped permissions: a user can be limited to server groups.

### Inventory and agents
- **FR-10** [1.0] Servers with name, description, group, labels; CRUD (admin), list/detail (all roles).
- **FR-11** [1.0] Enrollment token per server (15 min, single use); install script for Linux; agent enrolls.
- **FR-12** [1.0] Agent status: online / stale (no heartbeat 45 s) / offline (3 min) / revoked / never connected;
  agent version, OS, kernel, capabilities.
- **FR-13** [1.0] Revoke an agent; re-enroll a server.
- **FR-14** [3.0] Agent key rotation; minimum supported agent version and compatibility warnings.

### Monitoring
- **FR-20** [1.0] CPU, memory, swap, disk per mount, network rates, load, uptime per server, current and history
  (1 h, 24 h, 7 d, 30 d).
- **FR-21** [1.0] HTTP checks (status, latency, optional body substring) and TCP checks (connect latency), run by
  the control plane on an interval; history; status up/down/unknown. TLS certificate expiry checks: [3.0].
- **FR-22** [1.0] Service status for units listed in the agent policy.
- **FR-23** [2.0] Alert rules: metric thresholds with duration, check failures, agent offline; deduplicated.
- **FR-24** [3.0] Notification channels (generic webhook, Slack, Discord, ntfy); maintenance windows.

### Operations
- **FR-30** [1.0] Run a catalog action on a server with validated parameters; see status, output, exit code,
  duration; cancel a queued job.
- **FR-31** [1.0] Policy: action class → minimum role; disruptive actions confirm with the server name. (Approvals: FR-34.)
- **FR-32** [1.0] Execution history, filterable by server, action, status, actor.
- **FR-33** [1.0] Emergency stop (fleet-wide execution halt), audited.
- **FR-34** [2.0] Approvals: a second operator approves a pending execution; the requester cannot approve.

### Procedures and automation
- **FR-40** [2.0] Procedures: named, versioned, multi-step; per-step target, action, params, condition, retries,
  timeout, continue-on-failure (`when: always`). Wait-for-check steps: [3.0] (moved from 2.0).
- **FR-41** [2.0] Procedure runs as a recorded state machine; dry-run; cancel; resume after control-plane restart.
- **FR-42** [2.0] Schedules (interval) and event triggers (alert fired) with an automation policy that must
  explicitly allow operate/disruptive actions; rate limit (runs per hour, never overlapping). Daily-time schedules
  and a cooldown after a failed run: [3.0] (moved from 2.0).

### Incidents and dependencies
- **FR-50** [2.0] Incidents with severity, status (open/acknowledged/resolved), affected resources, timeline
  (alerts, executions, notes), search and filter.
- **FR-51** [2.0] Resources (application, database, cache, worker, external, service) and dependencies with
  provenance configured / observed / inferred.
- **FR-52** [2.0] Impact analysis before disruptive actions: dependents listed with provenance.
- **FR-53** [3.0] Health propagation and incident correlation through the dependency graph.

### Audit
- **FR-60** [1.0] Append-only audit log of every security-relevant event; viewable and filterable by admins.
- **FR-61** [4.0] Tamper-evident audit (hash chain) with a verification command.

### CLI
- **FR-70** [1.0] `opspilot login|logout|status|servers|actions|exec|executions|checks|config` with `--json`,
  meaningful exit codes, help.

## Non-functional requirements

- **NFR-1 Security.** Threat model `docs/threat-model.md`; no shell interpolation anywhere; secrets never logged.
- **NFR-2 Install.** Control plane: one binary + web assets, or one container. Agent: one static binary + a policy
  file + a systemd unit, installed by one script.
- **NFR-3 Footprint.** Agent idle RSS < 20 MB and < 1 % of one core at a 15 s heartbeat (measured in Phase 9).
- **NFR-4 Scale.** One control plane handles 200 agents at a 15 s heartbeat with p95 API latency < 100 ms
  (measured in Phase 9).
- **NFR-5 Reliability.** Control-plane restart never runs a job twice and never loses a result the agent
  delivered; agent restart resumes polling; jobs in flight when an agent disconnects end as `lost` after their
  deadline, never silently `succeeded`.
- **NFR-6 Compatibility.** API `/api/v1` and agent protocol `v1` are versioned; agents report their protocol
  version; the control plane refuses unsupported versions with a clear message.
- **NFR-7 Accessibility.** Dashboard keyboard-navigable, labelled controls, axe checks clean in CI.
- **NFR-8 Explainability.** Every policy denial, alert and automated action carries its reason in the API and UI.
