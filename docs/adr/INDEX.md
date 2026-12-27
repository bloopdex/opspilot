# Architecture decision records

| ADR | Title | Status |
|---|---|---|
| [001](001-product-position.md) | Product position — safe execution first, monitoring enough to act | accepted |
| [002](002-rust-single-binaries.md) | Rust for control plane, agent and CLI | accepted |
| [003](003-sqlite-state.md) | SQLite (WAL) for control-plane state | accepted |
| [004](004-agent-pull-over-https.md) | Agents connect out over HTTPS and long-poll for jobs | accepted |
| [005](005-agent-identity-and-signatures.md) | Per-agent Ed25519 keys, signed requests, signed jobs | accepted |
| [006](006-typed-capabilities-and-agent-policy.md) | Typed action catalog, enforced twice; never a shell | accepted |
| [007](007-dashboard-stack.md) | Dashboard — React, Vite, Tailwind, served by the control plane | accepted |
| [008](008-metrics-sampling.md) | Host metrics sampled by the agent, stored downsampled in SQLite | accepted |
| [009](009-procedures-as-recorded-state-machines.md) | Procedures run as recorded state machines; automation is an explicit policy | accepted |
| [010](010-resource-graph-and-impact.md) | A small resource graph explains impact; it does not decide | accepted |
| [011](011-notifications-and-sealed-secrets.md) | Notifications go through a queue, with channel URLs sealed at rest | accepted |
| [012](012-group-scoped-users.md) | Users can be limited to server groups; limits are enforced in queries, with 404s | accepted |
| [013](013-agent-key-rotation.md) | Agent keys rotate on an admin request, proved by the old key and confirmed by the new one | accepted |
| [014](014-audit-chain-and-backups.md) | The audit log is a hash chain; backups are checked copies taken online | accepted |

Format: Context/Problem → Options → Decision → Why → Consequences → Revisit when (SoT §17).
