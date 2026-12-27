# Proposed changes to the BloopLab Source of Truth — OpsPilot

**Status: PROPOSED, not applied.** The Source of Truth is the owner's decision layer and was being edited by another
session while OpsPilot was built, so this change is prepared here as a separate, reviewable record. Nothing in the
Source of Truth was modified. Each release updates the facts below before the owner applies them.

**Target file:** `A:\BloopLab\BloopLab-SOURCE-OF-TRUTH.md`, version 1.0.51 (checked 2026-12-27: Sections 6.13
SyncForge and 6.14 Tallyset are taken, 13 tool projects). OpsPilot becomes **Section 6.15**, changelog **1.0.52**. If
the file has changed again (SecretFlow is also unregistered, §21 item 10), use the next free numbers.

## §0 / §1 — counts

The file says "13 tool projects". With OpsPilot it would be 14. Update §0's opening and items 1 and 9 (list OpsPilot
as implemented), §1 *Scope*, the §6 heading, the §8 implemented list, the §19 state line and Assumptions 2–3.

## §6 Projects — new entry 6.15

> ### 6.15 OpsPilot — safe, explainable operational execution
>
> - **Purpose:** a self-hosted control plane and a lightweight agent per server for safe, explainable,
>   dependency-aware operational execution on a small fleet of Linux servers. Web dashboard first, CLI second.
>   Monitoring is a supporting feature ("enough to know when to act"). Evaluated by Section 18 in Phase 0:
>   average 7.4, Usefulness 8, Feasibility 6 → BUILD (narrowed; thin feasibility margin recorded).
>   `[IMPLEMENTED — v4.1.0]` (1.0: inventory, monitoring, checks, safe single operations; 2.0: procedures, approvals,
>   automation under explicit policy, alerts, incidents, dependencies and impact; 3.0: notification channels,
>   maintenance windows, correlation and health propagation, group-limited users, agent key rotation, reports; 4.0: hash-chained audit log with anchors, backup and
>   restore, OpenAPI 3.1 spec, upgrade tests from released databases, performance baselines; 4.1: audit verification in
>   the dashboard, a control-plane installer and separate service users, the Linux install path tested under real
>   systemd in CI, macOS in CI, a second security review's fixes)
> - **Problem:** small fleets are run over SSH with commands from memory, no record of who ran what, root shells for
>   one-service restarts, and impact guessed from memory. `[FACT from repo docs/research]`
> - **Design philosophy:** typed actions instead of shells; two-key authorization (the control plane authorizes
>   the operator, the agent authorizes again against a local policy file the control plane cannot change);
>   observe-only agents by default; every execution a signed, replay-protected record; nothing runs because a button
>   was clicked without a review step. `[FACT]`
> - **Non-goals:** arbitrary shell, SSH execution, configuration management, a metrics TSDB, log search, Kubernetes,
>   AI features. `[FACT]`
> - **Stack & why:** Rust 2024 single binaries (server, agent, CLI); axum; SQLite (WAL); Ed25519 via `ring`; React and
>   TypeScript dashboard. `[FACT]`
> - **Architecture:** agents connect out over HTTPS (heartbeat every 15 s, long-poll for jobs); requests and jobs are
>   signed; the agent pins the control-plane key, validates the job, checks its own policy, records the job in an
>   at-most-once ledger, then runs it by argv with a timeout and capped output. Emergency stop and agent revocation
>   are immediate. `[FACT]`
> - **Phases (10):** 0 Research and Product Definition → 1 Foundation → 2 MVP Inventory and Monitoring → 3 Remote
>   Operations Engine → 4 Procedures and Automation → 5 Incidents and Dependencies → 6 Advanced Monitoring →
>   7 Dashboard and CLI → 8 Security and Reliability Hardening → 9 Performance and Release. Releases 1.0 → 4.0
>   (repo ROADMAP.md). `[FACT]`
> - **Testing strategy:** in-process API suite; real server, agent and CLI processes; Playwright with a real server
>   and agent and axe (light and dark); CI on ubuntu-24.04, windows-2025 and macos-15; the Linux install, upgrade,
>   rollback, revocation and uninstall path under real systemd on a disposable runner; release archives smoke-tested
>   on all three OSes; cargo-deny, npm audit, CodeQL, ShellCheck; independent security reviews whose findings became
>   regression tests. `[FACT]`
> - **Relationships:** possible future edges to Vaultline (restore rehearsals as procedures), DeployScore
>   (operational signal) and EnvFP (drift). None activated (Section 7 rule).

## §7 Ecosystem

Add as **planned** edges, not active:

```
OpsPilot ··► Vaultline     (planned: run restore rehearsals as procedures)
OpsPilot ··► DeployScore   (planned: operational signal)
EnvFP    ··► OpsPilot      (planned: drift as an input)
```

## §8 Current Implementation State

New row:

| Project | Phase count | Current phase | Repo | Code | Tests | Benchmarks |
|---|---|---|---|---|---|---|
| OpsPilot | 10 | **v4.1.0 RELEASED (2026-12-27)**, MAINTENANCE: tag on `0fc591b`, release run 52180294077; archives for Linux x86_64, macOS aarch64, Windows x86_64 (each smoke-tested before publishing) with SHA256SUMS, verified after download; image `ghcr.io/bloopdex/opspilot:4.1.0` (`sha256:f2dba6e6…`). v4.0.0 (`ae7e6c2`, the original target), v3.0.0 (`bf84422`), v2.0.0 (`b0c904e`), v1.0.0 (`2cb16b3`) before it. | https://github.com/bloopdex/opspilot (public); local `A:\BloopLab\OpsPilot` | yes — Rust workspace: core, server (API, store, dispatch, checks), agent (policy, signed protocol, ledger, metrics), CLI; React dashboard; installers for systemd | yes — Rust tests (core 18, agent 10–11, server 54, cli 3, real-process e2e 1) on ubuntu-24.04, windows-2025 and macos-15 in CI; the Linux install/upgrade/rollback/revocation/uninstall path and a failing-service recovery under real systemd; 21 dashboard unit tests; Playwright e2e with axe | docs/performance.md: Windows desktop (200 agents, operator GET p95 12.8 ms; agent 15.7 MiB); hosted runners measured separately (ubuntu-24.04: p95 6.6 ms, agent 6.0 MiB RSS; macos-15: p95 13.1 ms, agent 8.9 MiB); audit verify/backup/restore of 20k records under 100 ms on all three |

In the "Nothing is implemented EXCEPT …" bullet, add **OpsPilot** with a pointer to its row.

## §19 Recommended Build Order

OpsPilot was built outside the order, like Vaultline and Weftcheck. Add it to §21 item 1's note.

## §21 Open Decisions & Known Discrepancies

Add:

> 10. **OpsPilot name clearance.** No trademark search was done. "OpsPilot" is a common compound; check it before
>     any promotion beyond the public repository.
> 11. **OpsPilot on real hosts.** The installers, systemd units and service control through sudo are tested under
>     real systemd on disposable CI runners (Ubuntu 24.04), never on the owner's servers. Installing there needs the
>     owner's authorization.

And in item 10 (OpsPilot and SecretFlow not registered): OpsPilot is registered by this change; SecretFlow remains.

## §22 Logseq Organization

No structural change: `pages/OpsPilot.md`, `pages/OpsPilot___Phase 0 … Phase 9 - <Name>.md`,
`pages/OpsPilot___Testing.md`, `pages/OpsPilot___Architecture.md` (created 2026-12-27).

## §23 Changelog

New row (version number assigned when applied):

> | 1.0.52 | <date applied> | **OpsPilot added (Section 6.15), v4.1.0, MAINTENANCE.** New project from the OpsPilot
> master prompt. Phase 0 BUILD-narrowed (7.4). v1.0.0 to v4.0.0 released 2026-12-27 (v4.0.0: tag on `ae7e6c2`, run
> 52113433086); post-release production-readiness cycle → **v4.1.0** (tag on `0fc591b`, run 52180294077, image
> `ghcr.io/bloopdex/opspilot:4.1.0`). Counts 13 → 14 tool projects. §21 item 10: OpsPilot registered. Next-project
> recommendation unchanged: BlastRadius (§18 re-score in the repo's FINAL-PRODUCTION-READINESS-REPORT: 7.9). Applies
> the repository's `docs/project/sot-change-proposal.md`. |
