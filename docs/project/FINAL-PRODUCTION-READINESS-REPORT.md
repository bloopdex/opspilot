# OpsPilot: final production-readiness report (4.1.0)

The post-4.0 cycle (2026-12-27): what was checked, fixed and shipped after v4.0.0, with the evidence for each claim.
The starting point is in [POST-4.0-BASELINE.md](POST-4.0-BASELINE.md); the operator scenarios are in
[OPERATIONAL-SCENARIOS.md](OPERATIONAL-SCENARIOS.md).

## Status

- **Release:** v4.1.0, a backward-compatible minor release (no database, API-breaking or protocol change). Release
  facts: see "Deployment" below. v4.0.0 stays published and unchanged.
- **Lifecycle stage (SoT §15):** MAINTENANCE. No v5.0.0 is planned or started.
- **Change set:** PR #1 (https://github.com/bloopdex/opspilot/pull/1), branch `post-4.0`, merged into `main` without
  rewriting history.

## What was built in this cycle

- **Audit verification in the dashboard** (Audit → Integrity): verify now or against an anchor; records checked, the
  current anchor, the first broken record with its details, an anchor that is gone or differs, the last verification.
  A failed request says nothing was verified. The API adds `anchor_status`, `verified_at`, and records each
  verification (`audit_verify`).
- **`packaging/install-server.sh`:** installs or upgrades the control plane as its own user; never overwrites
  `server.env`, keeps a changed unit as `.bak`, never starts or restarts the service, and prints the backup command
  for the data directory's current owner.
- **The Linux install path tested under real systemd** (`scripts/test-linux-install.sh`, CI job `linux-install`):
  4.0.0 installed as documented, upgrade, restarts, backup, rollback with restore, damaged-backup refusal, key
  rotation, revocation, agent replacement, uninstall, a fresh install, and scenario B (a failing service recovered by
  an automation through sudo).
- **Release archives smoke-tested** before publishing (`scripts/smoke-archive.sh`, in CI and in the release
  workflow).
- **macOS 15 (arm64) in CI**; **ShellCheck** on every script with no suppressions.
- **CLI:** `--ca-file`, refusal of plain http to other machines, help text for checks.
- **Timings** for audit verification, backup and restore; a manual `bench` workflow for Linux and macOS runners.
- **Docs:** control-plane install and uninstall, 4.1 upgrade notes, troubleshooting (installers, CLI, systemd start
  limit), configuration of outbound proxies, security and threat model, OpenAPI regeneration script.

## Engineering lessons

1. **Test the installation, not only the binaries.** Four defects were invisible to the unit, API and real-process
   suites and appeared only once the install path ran under systemd: the 4.0 → 4.1 backup ran as the wrong user,
   `backup` reported a permission error as a missing file, a check with `--interval 10` was refused, and systemd's
   start limit catches fast restart sequences.
2. **Process-global state breaks parallel tests and multi-instance code.** The audit verification flag was a
   `static`; parallel test servers refused each other. State belongs to the server instance, and flags held across
   an `.await` need a drop guard (a dropped request otherwise leaves them set).
3. **A shared Unix user is a shared secret.** Running the control plane and the agent as one user let the agent read
   the job-signing key. Separate service users cost one `useradd` and a documented upgrade step.
4. **Hosted CI runners are disposable hosts.** GitHub's ubuntu runners have real systemd and passwordless sudo, so
   destructive install and uninstall tests can run on every pull request without touching a real machine.
5. **Docs drift where no test reads them.** The API docs named an incident's timeline `events`; writing a test against
   the real response found it. The OpenAPI file is checked by a test; the prose tables are not.

## ADRs

No new ADR: the cycle changed no architectural decision. The separate service user is a packaging fix recorded in
the threat model (Security review 4.1, item 1) and the upgrade notes. Existing ADRs 001–014 still hold.

## Security

A new review of 4.0.0 (independent, read against the code, two findings reproduced as failing tests first) found two
high, two low-medium and five low issues, all fixed with regression tests: shared service user (High), operator
changes to a check behind an admin's automation (High), scoped incident timelines, Windows key file permissions, scoped
resource writes, tokens surviving password changes, CLI credentials over plain http, proxy variables bypassing the
address guard, data directories with the default umask. Details: [threat-model.md](../threat-model.md#security-review-41).
`cargo deny check` is clean; CodeQL passes. Not reviewed: the CI workflows themselves and the Windows service
wrappers. Residual risks are listed in the threat model (automations keep their authority after the creator is
demoted; an operator can retarget a procedure's wait step; owner-only directories are skipped with a warning when the
process is not the owner; no outbound proxy support).

## Testing

| Suite | Result (2026-12-27) |
|---|---|
| Rust (Windows, local) | agent 10, cli 3, core 18, server 54, real-process e2e 1; fmt, clippy `-D warnings` clean |
| Rust (CI) | the same suites on ubuntu-24.04, windows-2025 and macos-15 (run 52155555504) |
| Web | eslint, tsc, vitest 21, Playwright 1 (real server and agent, axe light and dark) |
| Linux install (CI, real systemd) | `LINUX-INSTALL-OK`, `ARCHIVE-SMOKE-OK 4.1.0 Linux x86_64` (run 52155555504) |
| Supply chain | `cargo deny check`: advisories, bans, licenses, sources ok |
| Shell | ShellCheck 0.12, every script, no suppressions |

## Performance

Windows (one desktop, see docs/performance.md): 200 agents, operator GET p95 12.8 ms (4.0 baseline, unchanged code
paths); agent idle 15.7 MiB; 20,000 audit records verified in 50 ms over the API, backup 82 ms, restore 80 ms.
Hosted runners (`bench` run 52179026071, recorded separately and not compared with Windows or each other):
ubuntu-24.04: agent idle 6.0 MiB RSS, 0.01 % CPU; 200 agents operator GET p95 6.6 ms; audit verify 32 ms, backup
46 ms, restore 63 ms. macos-15 (Apple M1, virtual): agent 8.9 MiB max, 0.15 % CPU; operator GET p95 13.1 ms; audit
verify 28 ms, backup 57 ms, restore 85 ms. NFR-3 and NFR-4 are met on all three.

## Deployment

- **v4.1.0** published 2026-12-27T22:30:29Z (not a draft): annotated tag on `0fc591b`, release run 52180294077
  (every CI gate including `linux-install`, three archive builds each smoke-tested, checksums, image, GitHub release).
  https://github.com/bloopdex/opspilot/releases/tag/v4.1.0
- Verified after publishing: all three archives downloaded and matched against `SHA256SUMS`; the Windows binaries
  report 4.1.0; the Linux archive holds the installer and the dashboard; `ghcr.io/bloopdex/opspilot:4.1.0`, `4.1` and
  `latest` resolve anonymously to `sha256:f2dba6e6…`.
- A release-candidate run before tagging (52179055624) passed the same pipeline without publishing.
- v4.0.0 is unchanged (still published with its four assets).
- Nothing was installed on any real server: real hosts need the owner's authorization.

## Reusable capabilities

- A disposable-host install test pattern (refuses to run without `OPSPILOT_DISPOSABLE_HOST=1`; old release installed
  from its published archive and checksums; upgrade, rollback and uninstall checked for leftovers).
- Archive smoke test that exercises a release layout end to end before publishing.
- Owner-only directories on Unix and Windows (`opspilot_core::restrict_dir`, `icacls` with SIDs).
- The audit verification UI states: success only after the backend completes, errors never shown as results.
- OpenAPI generation from the route table (`scripts/gen-openapi.mjs`) plus a drift test.

## Known limitations

- macOS: CI tests and an archive smoke test on hosted macOS 15 arm64 runners only; no native hardware validation.
- Linux: installation tested on Ubuntu 24.04 only; other distributions are expected to work wherever systemd and
  `useradd` behave the same, but are untested.
- Windows: no native service installer; the agent and server run as documented processes.
- Real hosts: never installed on the owner's servers in this cycle.
- Control-plane replacement was tested as a restore on the same host, not between two machines.
- One unexplained CI flake (run 52177894062, windows-2025, docs-only commit): in the real-process e2e test, one
  request from the test's own HTTP client to the local server was aborted (os error 10053) right after a procedure
  run; the server did not crash, and the rerun of the same commit passed. Not reproduced since; no retry was added,
  so a recurrence stays visible.
- No bulk enrollment or fleet installer; no recurring maintenance windows; no scheduled backups (systemd timer
  documented).

## Open follow-ups

- Native Windows service installer.
- Run the Linux install test on a second distribution (Debian or RHEL family) when a disposable runner is available.
- Install on one of the owner's servers, with their authorization, and record the result.
- A trademark check on the name before any promotion (SoT proposal).

## Potential future evolution

Planned edges in the SoT proposal: restore rehearsals of Vaultline backups as OpsPilot procedures; operational signal
for DeployScore; drift from EnvFP as an input. None is started; each needs the other tool first.

## Recommended next project (SoT §18 framework)

Per SoT §19 the next unbuilt project in order is **BlastRadius** (git diff → explained architectural impact). Scored
against §18 from its SoT §6.2 description and the BloopLab context, not from new research (a Phase 0 would re-score
it):

| Dimension | Score | Reason |
|---|---|---|
| Novelty | 7 | Impact with a reason per entity is uncommon; dependency graphs themselves are not new |
| Usefulness | 8 | Every change to a multi-service repo (ThornWA) needs this question answered |
| Engineering depth | 9 | tree-sitter extraction, graph construction, incremental caching, ranking |
| Learning value | 8 | Parsers and graph algorithms, which OpsPilot did not exercise |
| Reusability | 9 | ArchGraph reuses its graph; FocusTest and DeployScore consume its output |
| Difficulty | 8 | Cross-language extraction and precision are hard |
| Feasibility | 6 | Large for one developer; feasible if scoped to two languages first |
| Long-term potential | 8 | Grows with each language and signal |
| Open-source potential | 7 | Useful to others; competes with heavier commercial tools |
| Ecosystem value | 9 | Central to the change-intelligence cluster |

Average **7.9**, Usefulness 8, Feasibility 6: **BUILD** under §18 (average ≥ 6.5, Usefulness ≥ 7, Feasibility ≥ 6),
with the same thin feasibility margin OpsPilot had; narrow it in Phase 0 (one or two languages, one fixture repo).
