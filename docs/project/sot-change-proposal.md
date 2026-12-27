# Proposed changes to the BloopLab Source of Truth — OpsPilot

**Status: PROPOSED, not applied.** The Source of Truth is the owner's decision layer and was being edited by another
session while OpsPilot was built, so this change is prepared here as a separate, reviewable record. Nothing in the
Source of Truth was modified. Each release updates the facts below before the owner applies them.

**Target file:** `A:\BloopLab\BloopLab-SOURCE-OF-TRUTH.md`, version 1.0.45 (2026-12-27).

## §0 / §1 — counts

The file says "11 tool projects". With OpsPilot it would be 12. Update §0's opening, §1 *Scope* and the §6 heading.

## §6 Projects — new entry 6.13

> ### 6.13 OpsPilot — safe, explainable operational execution
>
> - **Purpose:** a self-hosted control plane and a lightweight agent per server for safe, explainable,
>   dependency-aware operational execution on a small fleet of Linux servers. Web dashboard first, CLI second.
>   Monitoring is a supporting feature ("enough to know when to act"). Evaluated by Section 18 in Phase 0:
>   average 7.4, Usefulness 8, Feasibility 6 → BUILD (narrowed; thin feasibility margin recorded).
>   `[IMPLEMENTED — v3.0.0]` (1.0: inventory, monitoring, checks, safe single operations; 2.0: procedures, approvals,
>   automation under explicit policy, alerts, incidents, dependencies and impact; 3.0: notification channels,
>   maintenance windows, correlation and health propagation, group-limited users, agent key rotation, reports)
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
>   and agent and axe (light and dark); CI on ubuntu-24.04 and windows-2025; cargo-deny, npm audit, CodeQL; an
>   independent security review whose findings became regression tests. `[FACT]`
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
| OpsPilot | 10 | **v3.0.0 RELEASED (2026-12-27)**, tag on `bf84422`, release run 52107519260; archives for Linux x86_64, macOS aarch64, Windows x86_64 with SHA256SUMS; image `ghcr.io/bloopdex/opspilot:3.0.0`. v2.0.0 (tag on `b0c904e`) and v1.0.0 (tag on `2cb16b3`) before it. Next: 4.0. | https://github.com/bloopdex/opspilot (public); local `A:\BloopLab\OpsPilot` | yes — Rust workspace: core, server (API, store, dispatch, checks), agent (policy, signed protocol, ledger, metrics), CLI; React dashboard | yes — Rust tests (core 15, agent 12/11, server 46, cli 2, real-process e2e 1) passing on ubuntu-24.04 and windows-2025 in CI (run 52106765907); 16 dashboard unit tests; Playwright e2e with axe | none yet (4.0 scope) |

In the "Nothing is implemented EXCEPT …" bullet, add **OpsPilot** with a pointer to its row.

## §19 Recommended Build Order

OpsPilot was built outside the order, like Vaultline and Weftcheck. Add it to §21 item 1's note.

## §21 Open Decisions & Known Discrepancies

Add:

> 10. **OpsPilot name clearance.** No trademark search was done. "OpsPilot" is a common compound; check it before
>     any promotion beyond the public repository.
> 11. **OpsPilot on real hosts.** The systemd units, `install-agent.sh` and service control through sudo are tested
>     only in CI containers and local processes, never on a real server. Installing on the owner's VPSes needs the
>     owner's authorization.

## §22 Logseq Organization

No structural change: `pages/OpsPilot.md`, `pages/OpsPilot___Phase 0 … Phase 9 - <Name>.md`,
`pages/OpsPilot___Testing.md`, `pages/OpsPilot___Architecture.md` (created 2026-12-27).

## §23 Changelog

New row (version number assigned when applied):

> | 1.0.46 | <date applied> | **OpsPilot added (Section 6.13).** New project from the OpsPilot master prompt. Phase 0
> BUILD-narrowed (7.4). v1.0.0, v2.0.0 and v3.0.0 released 2026-12-27 (v3.0.0: tag on `bf84422`, run 52107519260,
> image `ghcr.io/bloopdex/opspilot:3.0.0`). Applies the repository's `docs/project/sot-change-proposal.md`. |
