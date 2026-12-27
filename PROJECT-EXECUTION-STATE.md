# OpsPilot: project execution state

This file is updated at the end of every work cycle. On resumption, **verify** its claims (git log, test runs,
`gh release list`) before relying on them. Nothing here was done between sessions unless a commit shows it.

| Field | Value |
|---|---|
| Target version | 4.0.0 (reached); post-release maintenance release 4.1.0 |
| Current version | 4.1.0 (released) |
| Lifecycle stage (SoT §15) | MAINTENANCE |
| Current phase | none open: the post-4.0 production-readiness cycle is complete |
| Branch | `main` |
| Repository | https://github.com/bloopdex/opspilot (public) |
| Latest release | v4.1.0, 2026-12-27T22:30:29Z: annotated tag on `0fc591b` (main; PR #1 merged as `2d5f312`), release run 52180294077 (CI gate incl. linux-install, archives for 3 OSes each smoke-tested, checksums, image, GitHub release all succeeded), https://github.com/bloopdex/opspilot/releases/tag/v4.1.0; all 3 archives downloaded and checked against SHA256SUMS, Windows binaries report 4.1.0; image `ghcr.io/bloopdex/opspilot:4.1.0` = `4.1` = `latest` (`sha256:f2dba6e6…`, manifest fetched anonymously: 200) |
| Release before | v4.0.0, 2026-12-27T13:20:28Z: tag on `ae7e6c2`, release run 52113433086 (CI gate, 3 archives, checksums, image all succeeded), https://github.com/bloopdex/opspilot/releases/tag/v4.0.0 (Linux archive checked against SHA256SUMS), image `ghcr.io/bloopdex/opspilot:4.0.0` (`sha256:206ef8ec…`, manifest fetched anonymously: 200) |
| Earlier release (3.0) | v3.0.0, 2026-12-27T12:30:54Z: tag on `bf84422`, release run 52107519260 (CI gate, 3 archives, checksums, image all succeeded), https://github.com/bloopdex/opspilot/releases/tag/v3.0.0 (Linux and Windows archives checked against SHA256SUMS), image `ghcr.io/bloopdex/opspilot:3.0.0` (`sha256:951ead2f…`, manifest fetched anonymously: 200) |
| Earlier release | v2.0.0, 2026-12-27T11:18:56Z: tag on `b0c904e`, release run 52099570937 (CI gate, 3 archives, checksums, image all succeeded), https://github.com/bloopdex/opspilot/releases/tag/v2.0.0 (Linux archive checked against SHA256SUMS), image `ghcr.io/bloopdex/opspilot:2.0.0` (`sha256:293d321f…`, manifest fetched anonymously: 200) |
| Previous release | v1.0.0, 2026-12-27: tag on `2cb16b3`, release run 52091648948, https://github.com/bloopdex/opspilot/releases/tag/v1.0.0 (3 archives + SHA256SUMS; Linux archive checked against it), image `ghcr.io/bloopdex/opspilot:1.0.0` (`sha256:806a47f6…`, pulled anonymously) |
| Last updated | 2026-12-27 (4.1.0) |

## Phases

| Phase | Name | Release | Status |
|---|---|---|---|
| 0 | Research and Product Definition | 1.0 | DONE: `docs/research/phase-0-research.md`, `docs/product.md`, `docs/threat-model.md`, ADR-001…008 |
| 1 | Foundation | 1.0 | DONE: workspace, core crate, store/migrations, auth, CI configuration |
| 2 | MVP: inventory and monitoring | 1.0 | DONE: servers, enrollment, agent heartbeats and metrics, history, checks, overview |
| 3 | Remote Operations Engine | 1.0 | DONE: catalog, two-step authorization, signed jobs, at-most-once ledger, spool, lost-job detection, emergency stop |
| 4 | Procedures and Automation | 2.0 | DONE: versioned procedures, recorded runs (restart-safe), dry run, approvals, automations (schedule, alert) with policy |
| 5 | Incidents and Dependencies | 2.0 | DONE: incidents with timelines, resources, acyclic dependencies, impact before confirmation |
| 6 | Advanced Monitoring (alerts, notifications, correlation) | 2.0 / 3.0 | DONE: alert rules (2.0); channels, maintenance, correlation, health propagation, certificate expiry, reports (3.0) |
| 7 | Full Dashboard and CLI | 2.0 slice DONE | 2.0 pages (procedures, runs, approvals, incidents, alerts, resources, automations) and CLI commands |
| 8 | Security and Reliability Hardening | 3.0 slice DONE | independent reviews of 1.0, 2.0 and 3.0 (see below); group scopes and key rotation (3.0); continues each release |
| 9 | Performance, Packaging and Release | 4.0 slice DONE | packaging, CI, release workflow; baselines measured (docs/performance.md); upgrade tests from released databases |

## Milestones

- [x] M1 Research, requirements, threat model, ADRs (`94432ce`)
- [x] M2 Control plane, agent, signed protocol (`6f03c4e`)
- [x] M3 CLI and real-process end-to-end tests (`ba41783`)
- [x] M4 Dashboard with browser e2e and axe (`038f59a`)
- [x] M5 Packaging, CI, docs (`86aabf9`); repository created; CI green on GitHub (run 52090619444: lint, test ubuntu-24.04 and windows-2025, supply-chain, web, docker)
- [x] M6 v1.0.0 released (tag, archives, checksums, image) and confirmed by GitHub
- [x] M7 v2.0.0: server and CLI (`8e3d328`), dashboard (`eeed4ea`), review fixes and docs (`2587a8c`), FR-40/42 deviations recorded (`b0c904e`); CI run 52099044471 green on ubuntu-24.04 and windows-2025 (agent 12/11, cli 2, core 15, e2e 1, server 30, Playwright 1); released and confirmed by GitHub
- [x] M8 v3.0.0: `37b3f40`, `2c80f37`, `bf84422`; CI run 52106765907 green on ubuntu-24.04 and windows-2025 (agent 12/11, cli 2, core 15, e2e 1, server 46); released and confirmed by GitHub
- [x] M9 v4.0.0: `ae7e6c2`; CI run 52112811703 green on ubuntu-24.04 and windows-2025 (agent 12/11, cli 2, core 15, e2e 1, server 53; upgrade and OpenAPI tests on both); released and confirmed by GitHub

## Verified test results (local, Windows 11, Rust 1.99.1, Node 26, 2026-12-27)

| Suite | Result |
|---|---|
| `cargo test -p opspilot-core` | 15 passed |
| `cargo test -p opspilot-agent` | 11 passed |
| `cargo test -p opspilot-server` (in-process API suites 1.0–4.0, store, backup, upgrades from released databases, OpenAPI check) | 53 passed (4.0; 46 in 3.0, 30 in 2.0, 22 in 1.0) |
| `cargo test -p opspilot-cli` | 2 passed |
| `cargo test -p opspilot-e2e` (real server, agent and CLI processes, incl. a procedure run) | 1 passed (≈48 s; 3.0 adds key rotation, maintenance, report) |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| `cargo fmt --all --check` | clean |
| `cargo deny check` | advisories, bans, licenses, sources ok |
| `web`: eslint, tsc | clean |
| `web`: vitest | 16 passed |
| `web`: `npm audit --audit-level=high` | 0 vulnerabilities |
| `web`: Playwright e2e (real server and agent, axe light and dark, incl. procedure run, alert → incident, 3.0 channels, maintenance, reports, key rotation) | 1 passed (≈1.2 min) |

CI on GitHub runs the same Rust suites on ubuntu-24.04 and windows-2025 (identical counts), the web suites, and
builds and smoke-tests the container (non-root, health check).

## Post-4.0 cycle (4.1.0)

Baseline: `docs/project/POST-4.0-BASELINE.md`. Report: `docs/project/FINAL-PRODUCTION-READINESS-REPORT.md`.
Scenarios A–F: `docs/project/OPERATIONAL-SCENARIOS.md`.

| Gate (2026-12-27) | Result |
|---|---|
| Local, Windows 11 | fmt, clippy `-D warnings`, cargo deny clean; agent 10, cli 3, core 18, server 54, e2e 1; eslint, tsc, vitest 21, Playwright 1 |
| CI on `2d5f312` (run 52179013631) and the tag (release run 52180294077) | lint (incl. ShellCheck), tests on ubuntu-24.04, windows-2025, macos-15, web, supply-chain, docker, linux-install (`LINUX-INSTALL-OK`) all succeeded |
| Release candidate (run 52179055624) | `ARCHIVE-SMOKE-OK 4.1.0` on Darwin arm64, Linux x86_64, Windows x86_64 |
| Bench (run 52179026071) | Linux and macOS runners: NFR-3 and NFR-4 met (docs/performance.md) |

Failures and fixes (4.1): the audit verification flag was process-wide (parallel servers got 409; now per server,
with a drop guard); `--interval 10` refused by the default timeout; the 4.0 → 4.1 pre-upgrade backup ran as the wrong
user and `backup` reported the permission error as a missing file; systemd's start limit in the test's quick
restarts; docs/api.md named the incident timeline `events`; one Windows CI flake (run 52177894062, connection aborted
in the real-process test, passed on rerun; not retried in code). The 4.1 security review's nine findings: see
Security findings.

**Before 4.1 (now done):** macOS builds, systemd units and `install-agent.sh` on a real host, service control through
sudo or a real Windows service. Performance is measured on Windows only (docs/performance.md: agent 15.7 MiB and
0.03 % CPU idle; 200 agents with operator GET p95 12.8 ms).

## Failures and fixes (4.0)

- The first 200-agent run had multi-second tail latencies: a debug build and tests compiled on the same machine during
  the run. Re-run with nothing else running (no request over 250 ms); only that run is recorded.
- The load test's "poll returning a job" measured idle long-poll time; replaced by delivery time (request → agent).
- Upgrade fixtures made by the real released binaries carried this machine's hostname, disks and CPU (system.info,
  heartbeats, audit details): `scripts/scrub-fixture.mjs` replaces them with neutral values before they are committed.
- The 4.0 security review's eight findings: see Security findings.

## Failures and fixes (3.0)

- Reports missed records from the current second (`<` instead of `<=`).
- Ending a maintenance window in the second it started broke `CHECK(ends > starts)` (500): a window not yet
  started is deleted, a running one ends now.
- Changing an alert rule resolved its alerts without notifying channels: "resolved" is queued before routing changes.
- The e2e ran stale binaries ("unrecognized subcommand"): `cargo build --workspace` first.
- Self-review: the agent dropped an unconfirmed key when the rotation response was lost; it now keeps it.
- The 3.0 security review's eight findings: see Security findings.

## Failures and fixes (2.0)

- The automations test waited one tick too long: `runs::tick` now advances runs after starting due automations.
- A clap argument named `version` clashed with `--version`: renamed to `--at-version`.
- The browser e2e matched two `logs.tail` links once a procedure run added one: `.first()`.
- The 2.0 security review's seven findings: see Security findings.

## Failures and fixes (1.0)

Recorded in commit messages; notable ones:
- Signed agent requests failed behind the nested router (`Uri` lacked `/agent/v1`). Fixed by signing over
  `OriginalUri`.
- The TCP-check test shared a listener with the HTTP check and consumed its reply. Fixed with separate listeners.
- CI on GitHub: the e2e test could not find the binaries under cargo's newer build-dir layout. Fixed by searching
  the test executable's ancestors.
- `npm ci` failed after a blanket version replace in `package-lock.json`. Fixed by restoring the lock file and
  changing only the root entries.

## ADRs

001 product position · 002 Rust single binaries · 003 SQLite state · 004 agent pull over HTTPS · 005 agent identity
and signatures · 006 typed capabilities and agent policy · 007 dashboard stack · 008 metrics sampling
· 009 procedures as recorded state machines · 010 resource graph and impact · 011 notifications and sealed
secrets · 012 group-scoped users · 013 agent key rotation · 014 audit chain and backups (`docs/adr/INDEX.md`).

## Security findings

An independent security review (2026-12-27) confirmed six findings (one High, two Medium, one Medium-low, two
Low); all are fixed in `b236fa9` with regression tests. Details: `docs/threat-model.md` § Security review (1.0). The threat model's residual risks are listed in `docs/threat-model.md` and
`docs/security.md` § Known limits.

An independent review of 2.0 (2026-12-27) confirmed seven findings (two High, two Medium, three Low), all fixed
with tests (`authority_cannot_be_borrowed_or_doubled`, `runs_continue_after_a_restart`). Details:
`docs/threat-model.md` § Security review (2.0). Plausible, documented as residual risks: emergency stop mid-run,
server renames redirecting steps, alert pass under the database lock.

An independent review of 3.0 (2026-12-27) confirmed eight findings (two High, two Medium, two Medium-low, two Low),
all fixed with tests (`review_findings_stay_fixed`, `a_trickling_server_cannot_hold_the_probe` and others).
Details: `docs/threat-model.md` § Security review (3.0); its hardening suggestions are applied or listed as
residual risks.

An independent review after 4.0.0 (2026-12-27) confirmed nine findings (two High, two Low-medium, five Low), all
fixed with regression tests in 4.1.0. Details: `docs/threat-model.md` § Security review (4.1).

An independent review of 4.0 (2026-12-27) confirmed eight findings (two Medium, one Medium-low, one Low-medium, four
Low), all in backup, restore and verification, all fixed with tests. Details: `docs/threat-model.md` § Security
review (4.0).

## Assumptions and deviations

- `BloopLab-Project-Lifecycle.md` does not exist anywhere on the machine. SoT §15 (Project Lifecycle) is used instead.
- The SoT was being edited by another session during this work. The SoT update is therefore **prepared, not
  applied**: `docs/project/sot-change-proposal.md`.
- 1.0 uses the GitHub account `bloopdex` (authenticated with `gh`). No paid services and no real production hosts
  are used. Every execution test runs against local processes in temporary directories.

## Done after the 1.0 release

- Logseq pages written: `S:\Logseq\pages\OpsPilot.md`, the Phase 0–9 pages, Testing, Architecture.
- SoT change prepared, not applied: `docs/project/sot-change-proposal.md`.

## Next action

None required: 4.1.0 is released; no v5 is planned. Open follow-ups (not started): a native Windows service installer;
the Linux install test on a second distribution; an install on one of the owner's servers (needs their
authorization); a trademark check on the name. Applying the SoT proposal is for the SoT owner.
