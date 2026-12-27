# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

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
