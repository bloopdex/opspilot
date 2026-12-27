# ADR-003: SQLite (WAL) for control-plane state

- Status: accepted (2026-12-27)

**Problem.** The control plane stores accounts, inventory, executions, audit and metric history.

**Options.** PostgreSQL (operational burden: a second service to install, back up and upgrade); embedded KV (no
queries); SQLite.

**Decision.** One SQLite database in WAL mode, `synchronous=FULL`, foreign keys on, schema versioned with
`PRAGMA user_version` and forward-only migrations that run at start. Metrics are downsampled (raw 48 h, 5-minute
rollups 30 days) so the file stays bounded.

**Consequences.** One process owns the database: no horizontal scaling of the control plane. Backup is a single
consistent `VACUUM INTO` copy. Target scale: hundreds of agents, not tens of thousands.

**Revisit when** a deployment needs more than one control-plane process, or write latency under measured load
exceeds the heartbeat interval.
