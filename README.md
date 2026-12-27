# OpsPilot

Safe, explainable server operations for small teams. A self-hosted control plane with a web dashboard and a CLI,
plus a lightweight agent on each server.

OpsPilot shows the health of your servers. It also runs operational actions on them, such as reading a log,
restarting a service or running a command you defined. Every action passes two independent authorizations:

1. **The control plane** checks your role against the action's risk class. Disruptive actions also need the server
   name typed again. Nothing is queued while the emergency stop is engaged.
2. **The agent on the server** checks its own local policy file (`agent.toml`). The control plane can never change
   that file. A new agent starts observe-only.

There is no shell anywhere. Commands are argv arrays that the host defines, with a pattern for each argument. Every
request records who asked, why, and why it was allowed. Jobs are signed. An agent runs a job at most once, and a job
whose outcome is unknown is reported as *lost*, never as a success.

> Status: **4.1.0**. Inventory, monitoring, checks, remote operations, procedures, approvals, automation, alerts,
> incidents and dependencies, notifications, maintenance windows, correlation, group limits, agent key rotation,
> reports, a tamper-evident audit log and online backups, from the dashboard and the CLI. The API is described in
> [docs/openapi.json](docs/openapi.json); measured baselines are in [docs/performance.md](docs/performance.md).
> Tested in CI on Linux, Windows and macOS (arm64); the Linux installation, upgrade and recovery paths are tested
> under real systemd ([docs/installation.md](docs/installation.md)).

## What it does (4.0)

| Area | Included |
|---|---|
| Inventory | Servers, groups and labels; one-time enrollment tokens; agent status (online, stale, offline, revoked); host facts |
| Monitoring | CPU, memory, swap, load, network, disks, uptime; history from 1 hour to 30 days; failed services; a "needs attention" overview |
| Checks | HTTP (status, latency, body substring, certificate expiry) and TCP checks run by the control plane, with availability and failure history |
| Operations | `system.info`, `process.list`, `service.status/start/stop/restart`, `logs.tail`, `command.run` (host-defined), `check.http/tcp` from the host |
| Procedures | Versioned multi-step runbooks with conditions, retries and timeouts; dry run; runs recorded step by step that survive a restart |
| Automation | Admin-defined, disabled by default: a pinned procedure on an interval, a daily time or an alert, limited to allowed classes and a rate, with a cooldown after failures; blocked by maintenance windows |
| Incidents | Alert rules (metric, check, agent offline), incidents with a timeline, related alerts grouped into one incident, resources with dependencies and propagated health, and the impact of an action shown before you confirm it |
| Notifications | Webhook, Slack, Discord and ntfy channels per alert rule, URLs encrypted at rest, retried delivery with a log; maintenance windows hold alerts back |
| Reports | Availability, executions, runs and incident response times per period, with CSV export |
| Safety | A second person's approval per class or procedure, risk classes, a role policy, typed confirmation, the emergency stop, the agent's local policy, signed jobs, at-most-once execution, an audit log that is a verifiable hash chain, checked from the dashboard, the API or the CLI |
| Operations of OpsPilot itself | Online backup and checked restore, upgrades tested from every release, an OpenAPI description |
| Access | Users with viewer, operator and admin roles, optionally limited to server groups; API tokens for the CLI; CSRF-protected sessions; agent key rotation and a minimum agent version |

It does not replace Prometheus, Ansible or a full RMM. See [docs/research/phase-0-research.md](docs/research/phase-0-research.md)
for the positioning.

## Quick start (local trial)

You need Rust 1.89+ and Node 24+.

```sh
cargo build --release --workspace
(cd web && npm ci && npm run build)
./target/release/opspilot-server serve --web-dir web/dist
```

The server prints a one-time **setup token**. Open http://127.0.0.1:8080, create the administrator, then:

1. **Servers → Add server**, then **Enroll agent**. Copy the command.
2. On the server (for a trial, the same machine):
   ```sh
   opspilot-agent enroll --url http://127.0.0.1:8080 --token ope_… --policy ./agent.toml --state-dir ./agent-data
   opspilot-agent run --policy ./agent.toml --state-dir ./agent-data
   ```
   Start from [`packaging/agent.toml.example`](packaging/agent.toml.example). Without a policy file the agent only
   observes.
3. Watch the server come online. Then run `system.info` from its page, or from the CLI:
   ```sh
   opspilot login --url http://127.0.0.1:8080
   opspilot status
   opspilot exec my-server system.info
   ```

For production (HTTPS, systemd, containers), see [docs/installation.md](docs/installation.md).

## Documentation

| | |
|---|---|
| [Installation](docs/installation.md) | Control plane (binary, systemd, container) and agents |
| [Configuration](docs/configuration.md) | Server settings, remote access, the agent policy |
| [Operations](docs/operations.md) | Day-to-day use: enrolling, running actions, the emergency stop |
| [Security](docs/security.md) | The security model in practice; [threat model](docs/threat-model.md) |
| [Agent architecture](docs/agent-architecture.md) | Protocol, signatures, job lifecycle, at-most-once execution |
| [API](docs/api.md) · [CLI](docs/cli.md) | HTTP API v1 and the `opspilot` command |
| [Troubleshooting](docs/troubleshooting.md) | Common problems and what they mean |
| [Backup and restore](docs/backup-and-restore.md) · [Upgrading](docs/upgrading.md) | Keeping state safe across versions |
| [Development](docs/development.md) · [Architecture](ARCHITECTURE.md) | Building, testing, the code layout |
| [Decisions](docs/adr/INDEX.md) | Architecture decision records |

## License

MIT. See [LICENSE](LICENSE).
