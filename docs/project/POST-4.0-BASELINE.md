# OpsPilot after 4.0.0: baseline

Written at the start of the post-release cycle (2026-12-27), before any change in this cycle. Each claim is in the
section that matches how it was established: checked in this cycle, recorded earlier but not re-checked, or a limit.

## Verified in this cycle

| Fact | How it was checked |
|---|---|
| `main` is at `e31b89c` ("Record the v4.0.0 release"), clean working tree; tags v1.0.0–v4.0.0 | `git status`, `git log`, `git tag` |
| Release v4.0.0 is published, not a draft: tag on `ae7e6c2`, release run 52113433086, 2026-12-27T13:20:28Z | `gh release view v4.0.0`, `gh run view` |
| The three v4.0.0 archives (Linux x86_64, macOS arm64, Windows x86_64) match `SHA256SUMS` | downloaded again, `sha256sum -c` |
| The Windows 4.0.0 binaries report 4.0.0; the archives contain `web/` and `packaging/` | run, listed |
| `ghcr.io/bloopdex/opspilot` has 1.0.0, 1.0, 2.0.0, 2.0, 3.0.0, 3.0, 4.0.0, 4.0 and latest; 4.0.0 is a multi-arch index with an amd64 image | registry API, anonymous |
| CI (run 52115171110) and CodeQL (run 52115171060) succeeded on `e31b89c` | `gh run view` |
| The 4.0.0 suites pass locally (Windows 11, Rust 1.99.1, Node 26) | `cargo test --workspace`, vitest, Playwright |

## Recorded earlier, not re-checked in this cycle

- The 4.0 performance baselines (docs/performance.md): one Windows machine only.
- The 1.0–4.0 security reviews and their fixes (docs/threat-model.md): accepted as recorded; this cycle runs a new
  review instead of re-running the old ones.
- Earlier releases' archives and images: only v4.0.0's were downloaded again.

## Known limitations at 4.0.0

- macOS: the release built a macOS arm64 archive, but no test had run on macOS. CI tested Linux and Windows only.
- The Linux install path (systemd units, `install-agent.sh`, service control through sudo) had never run on a real
  host: CI tested the binaries, not the installation.
- No installer for the control plane on Linux; the docs listed manual steps.
- Audit verification only from the CLI (`opspilot audit-verify`, `opspilot-server verify-audit`); the dashboard could
  not verify the chain.
- Shell scripts were not linted.
- Performance measured on Windows only; no figures for audit verification, backup or restore.
- No native Windows service installer (documented in docs/installation.md).

## Defects found at the start of this cycle

From the new security review (details and fixes: docs/threat-model.md, "Security review (4.1)"):

| ID | Severity | Defect |
|---|---|---|
| H1 | High | The control plane and the agent shared the `opspilot` user, so a compromised agent could read the control plane's signing key |
| H2 | High | An operator could change or delete a check that an administrator's automation depends on |
| M1 | Low–Medium | Incident timelines showed group-scoped users events from servers outside their groups |
| M2 | Low–Medium | On Windows the agent's key was readable by every local user |
| L1 | Low | Group-scoped users could write resources and dependencies on servers outside their groups |
| L2 | Low | API tokens survived a password change or reset |
| L3 | Low | The CLI sent credentials over plain http to non-local addresses |
| P1 | Low (plausible) | Proxy environment variables could route checks past the address guard |
| P2 | Low (plausible) | Data directories were created with the default umask |

Found by the new CI jobs during this cycle:

- The audit verification flag was process-wide, so two servers in one process (the test suites) refused each other's
  verifications with 409.
- A check created with `--interval 10` and no timeout was refused: the default timeout (10 s) equalled the interval.
- Upgrading 4.0 → 4.1 (found while writing the 4.1 installer, by the Linux install test): until the restart the data
  directory still belongs to 4.0's `opspilot` user, so a pre-upgrade backup as `opspilot-server` could not read it,
  and `backup` reported the permission error as a missing database. The installer now prints the backup command for
  the directory's current owner.

## Deferred

- Native Windows service installer.
- Linux distributions other than Ubuntu 24.04 (the CI runner).
- Revisiting automations after their creator is demoted (by design: an automation's authority is fixed when an
  administrator enables it; recorded as a residual risk).

## Environmental limitations

- `BloopLab-Project-Lifecycle.md`, named by the BloopLab process, does not exist in `A:\BloopLab`. The lifecycle
  stages in the Source of Truth (§15) were used instead.
- No Mac hardware: macOS is tested on GitHub's hosted macOS 15 arm64 runners only.
- No disposable Linux machine locally: the Linux install path is tested on GitHub's ubuntu-24.04 runners, which
  have real systemd and passwordless sudo and are discarded after each job.
- Performance on Linux and macOS comes from shared hosted runners, so those numbers are noisier than a dedicated
  machine and are not compared with the Windows figures.
