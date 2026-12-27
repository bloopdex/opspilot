# OpsPilot: project execution state

This file is updated at the end of every work cycle. On resumption, **verify** its claims (git log, test runs,
`gh release list`) before relying on them. Nothing here was done between sessions unless a commit shows it.

| Field | Value |
|---|---|
| Target version | 4.0.0 |
| Current version | 1.0.0 |
| Lifecycle stage (SoT §15) | EVOLUTION (toward 2.0) |
| Current phase | 1.0 release; then Phase 4 (Procedures and Automation) for 2.0 |
| Branch | `main` |
| Repository | https://github.com/bloopdex/opspilot (public) |
| Latest release | v1.0.0, 2026-12-27: tag on `2cb16b3`, release run 52091648948, https://github.com/bloopdex/opspilot/releases/tag/v1.0.0 (3 archives + SHA256SUMS; Linux archive checked against it), image `ghcr.io/bloopdex/opspilot:1.0.0` (`sha256:806a47f6…`, pulled anonymously) |
| Last updated | 2026-12-27 |

## Phases

| Phase | Name | Release | Status |
|---|---|---|---|
| 0 | Research and Product Definition | 1.0 | DONE: `docs/research/phase-0-research.md`, `docs/product.md`, `docs/threat-model.md`, ADR-001…008 |
| 1 | Foundation | 1.0 | DONE: workspace, core crate, store/migrations, auth, CI configuration |
| 2 | MVP: inventory and monitoring | 1.0 | DONE: servers, enrollment, agent heartbeats and metrics, history, checks, overview |
| 3 | Remote Operations Engine | 1.0 | DONE: catalog, two-step authorization, signed jobs, at-most-once ledger, spool, lost-job detection, emergency stop |
| 4 | Procedures and Automation | 2.0 | NOT STARTED |
| 5 | Incidents and Dependencies | 2.0 | NOT STARTED |
| 6 | Advanced Monitoring (alerts, notifications, correlation) | 2.0 / 3.0 | NOT STARTED |
| 7 | Full Dashboard and CLI | 1.0 slice DONE | 1.0 pages and CLI done; grows with each release |
| 8 | Security and Reliability Hardening | 1.0 slice DONE | threat model, independent security review (see below); continues each release |
| 9 | Performance, Packaging and Release | 1.0 slice DONE | packaging, CI, release workflow; performance baselines are 4.0 |

## Milestones

- [x] M1 Research, requirements, threat model, ADRs (`94432ce`)
- [x] M2 Control plane, agent, signed protocol (`6f03c4e`)
- [x] M3 CLI and real-process end-to-end tests (`ba41783`)
- [x] M4 Dashboard with browser e2e and axe (`038f59a`)
- [x] M5 Packaging, CI, docs (`86aabf9`); repository created; CI green on GitHub (run 52090619444: lint, test ubuntu-24.04 and windows-2025, supply-chain, web, docker)
- [x] M6 v1.0.0 released (tag, archives, checksums, image) and confirmed by GitHub
- [ ] M7 v2.0.0 · M8 v3.0.0 · M9 v4.0.0

## Verified test results (local, Windows 11, Rust 1.99.1, Node 26, 2026-12-27)

| Suite | Result |
|---|---|
| `cargo test -p opspilot-core` | 15 passed |
| `cargo test -p opspilot-agent` | 11 passed |
| `cargo test -p opspilot-server` (incl. in-process API suite) | 22 passed |
| `cargo test -p opspilot-cli` | 2 passed |
| `cargo test -p opspilot-e2e` (real server, agent and CLI processes) | 1 passed (≈32 s) |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| `cargo fmt --all --check` | clean |
| `cargo deny check` | advisories, bans, licenses, sources ok |
| `web`: eslint, tsc | clean |
| `web`: vitest | 12 passed (3 files) |
| `web`: `npm audit --audit-level=high` | 0 vulnerabilities |
| `web`: Playwright e2e (real server and agent, axe light and dark) | 1 passed (≈35 s); one colour-contrast flake fixed by measuring with reduced motion |

CI on GitHub runs the same Rust suites on ubuntu-24.04 and windows-2025 (identical counts), the web suites, and
builds and smoke-tests the container (non-root, health check).

**Not yet verified:** macOS builds, systemd units and `install-agent.sh` on a real host, service control through
sudo or a real Windows service. No performance measurements exist yet (NFR-3/NFR-4 are 4.0 work).

## Failures and fixes (this release)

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
(`docs/adr/INDEX.md`).

## Security findings

An independent security review (2026-12-27) confirmed six findings (one High, two Medium, one Medium-low, two
Low); all are fixed in `b236fa9` with regression tests. Details: `docs/threat-model.md` § Security review (1.0). The threat model's residual risks are listed in `docs/threat-model.md` and
`docs/security.md` § Known limits.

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

Start 2.0 (ROADMAP.md § 2.0): procedures and automation policy, then alerts, incidents and dependencies.
