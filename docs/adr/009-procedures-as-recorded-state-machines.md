# ADR-009: Procedures run as recorded state machines; automation is an explicit policy

- Status: accepted (2026-12-27)

**Context.** 2.0 adds multi-step procedures, schedules and alert triggers. A run spans minutes and must survive a
control-plane restart. Automation must never become a way around the role policy, the typed confirmation or the
agent's own policy.

**Options.** A workflow engine (Temporal, a job queue): another service to run and secure. An in-memory task per run:
lost on restart. Rows in the existing SQLite database, advanced by a tick.

**Decision.**
- A procedure is a versioned list of typed steps (server, action, params, `when`, retries, timeout). A run snapshots
  the steps of the version it started from; later edits never change it.
- The engine is crash-only: every 2 s it reads the running runs and advances each one from its stored state (the
  current step's execution, its retries, the next step). Every transition is a `run_events` row. Every step execution
  carries the run's id; if the control plane stops between queueing a step and recording it, the next tick adopts
  that execution instead of queueing the step again (tested).
- Authority is decided once, at start: the starter's role must cover the highest class in the procedure, and a
  disruptive step needs the procedure name typed. Each step still passes the catalog, the agent's advertised
  capabilities and the emergency stop when it is enqueued, and the agent's local policy when it runs.
- Approvals: a class or a procedure can require a second person. The request is held (`pending_approval`) until a
  different user with the required role approves it, within one hour; otherwise it is rejected and nothing runs.
- Automations are admin-defined policies: one procedure, pinned to a version; the classes it may run; at most
  `max_runs_per_hour` (1–60); never two runs at once. They are created disabled, and enabling one needs its name
  typed. Schedules and alert triggers start runs only through an enabled automation.

**Why.** No new service, the same audit trail and the same checks as a single execution. The state a person needs
to understand a run (what ran, why, what was skipped) is the state the engine runs from.

**Consequences.** Step latency is the tick (up to 2 s) plus agent delivery. A run keeps the authority of the person
who started it even if their role changes later (documented in the threat model). Runs on one control plane only.

**Revisit when** runs need parallel steps or cross-instance scheduling (3.0 high availability, if ever).
