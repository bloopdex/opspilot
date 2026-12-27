# Operational scenarios (4.1)

Six situations an operator meets, run against the real product. For each: what should happen, what the tests show
happens, the gaps, and the tests that cover it. "Linux test" is `scripts/test-linux-install.sh`, run by CI's
`linux-install` job on a disposable ubuntu-24.04 runner with real systemd, Caddy and a private CA. "Real processes" is
`crates/opspilot-e2e/tests/real_processes.rs` (server, agent and CLI binaries; Linux, Windows and macOS in CI).

## A. New infrastructure

**Expected:** install the control plane, create the first administrator, add a server, enroll its agent, see it
online, add a check, run a read-only action.

**Actual:** works as documented. The Linux test does it twice: once with 4.0.0 and its own docs, once from scratch with
the 4.1 installers (`install-server.sh`, `install-agent.sh`), behind Caddy with a private CA. The CLI logs in with
`--ca-file`, the agent enrolls with `--ca-file`, a TCP check goes up, `system.info` runs.

**Failures found:** a check added with `--interval 10` was refused (the default timeout equalled the interval). Fixed
in 4.1: the default timeout is 10 s or the interval minus one.

**Gaps:** one server at a time: no bulk enrollment and no fleet installer; the agent binary has to be copied to each
host. Tested on Ubuntu 24.04 only.

**Tests:** Linux test (steps "Install the 4.0.0 control plane", "Fresh installation"); real processes; the in-process
API suites.

## B. A service fails

**Expected:** a service dies → its check goes down → an alert fires and opens an incident → the team's channel is
notified → the incident shows what is affected → a procedure (by hand, or an automation the administrator enabled)
restarts the service → the check is up again → the alert resolves and the channel is told.

**Actual:** the Linux test runs exactly this on real systemd. `demo-web.service` (a plain unit with `Restart=no`) is
killed with SIGKILL. The control plane's TCP check goes down, the alert rule fires and opens an incident, a webhook
receiver gets the `firing` message, the alert-triggered automation runs `restart-demo-web`: `service.restart` through
the agent, `sudo -n` and the sudoers line `install-agent.sh` printed, then a wait step until the check is up. The
service is active again, the alert resolves, the receiver gets `resolved`, and the incident's timeline holds the run.
In CI run 52155555504 the service was active again 34 s after the step began (that includes setting up the
channel, procedure, rule and automation), and the incident's timeline read: opened → alert #1 firing (connection
refused) → run #1 restart-demo-web → execution service.restart unit=demo-web.service on host-2 → run succeeded →
alert resolved. Impact (which resources depend on the failed one) is covered by the in-process suites, where resources
and dependencies are declared.

**Failures found:** none in the product. Writing the test found that docs/api.md named an incident's timeline
`events`; it is `timeline` (fixed).

**Gaps:** the operator still resolves the incident by hand (by design: recovery of the check does not prove the
incident is over). Impact needs resources and dependencies declared first; nothing is discovered.

**Tests:** Linux test (step "Scenario B"); `alerts_open_incidents_and_impact_is_explained`,
`notifications_reach_channels_and_maintenance_quiets_alerts`, `alerts_on_shared_resources_join_one_incident`
(in-process); the browser e2e walks alert → incident in the dashboard.

## C. Planned maintenance

**Expected:** a window on a server holds alerts back; an administrator's window also blocks automations; ending it
lets real problems fire again.

**Actual:** as expected. A window holds new alerts and their notifications back; when it ends, a condition still
present fires. Blocking windows stop automations from starting (by default for an administrator's window). Windows are started and ended from the CLI in the real-process test.

**Gaps:** not exercised on the Linux host (same code path as the in-process suites). No recurring windows.

**Tests:** `notifications_reach_channels_and_maintenance_quiets_alerts`,
`wait_steps_daily_schedules_cooldowns_and_blocking_windows` (in-process); real processes (CLI `maintenance start`,
`list`, `end`).

## D. A compromised or retired host: revoke, rotate, audit

**Expected:** an administrator revokes an agent and it stops at once and stays stopped; a suspected key is rotated;
the audit log records both and can be shown to be intact.

**Actual:** on the Linux host, a key rotation completes at the next heartbeat and work continues; a revoked agent exits
with code 3, systemd does not restart it (`RestartPreventExitStatus=3`, NRestarts unchanged, unit failed). The audit
chain verifies from the CLI, the API and, since 4.1, the dashboard, and each verification is itself recorded.

**Failures found (review, fixed in 4.1):** API tokens survived a password change or reset; the agent's key on Windows
was readable by local users; the control plane and agent shared a Unix user.

**Gaps:** revoking does not wipe the host; the operator removes the agent (documented uninstall).

**Tests:** Linux test (steps "Rotate key", "Revoke"); `agent_keys_rotate_only_when_an_admin_asks`,
`the_audit_chain_is_verified_over_the_api`, `post_4_0_review_findings_stay_fixed` (in-process); dashboard unit tests and
the browser e2e for verification.

## E. Backup, restore, and rollback after a failed upgrade or restore

**Expected:** backups while running; restore refuses a damaged backup and never leaves the data half-replaced; after
a bad upgrade, the old binaries plus the pre-upgrade backup bring the old version back.

**Actual:** on the Linux host: a backup before the upgrade, the upgrade, then a rollback to the 4.0.0 binaries with
`restore` of that backup; 4.0.0 serves the old data with the audit chain intact; then the upgrade again. A backup with
one byte changed is refused and the data directory is unchanged. `restore` keeps what it replaces in
`pre-restore-<time>`.

**Gaps:** no scheduled backups (use a systemd timer or cron; documented). Off-host copies are the operator's job.

**Tests:** Linux test (steps "Rollback", "A damaged backup"); `crates/opspilot-server/src/backup.rs` tests (failure
part-way, broken audit, concurrent restores); real processes (backup while running, restore refused while running,
restored copy serves the same state).

## F. Replacing a machine

**Expected:** a server's disk is replaced or the OS reinstalled: the new agent takes over the same server record and
its history. For the control plane: restore the latest backup on the new host.

**Actual:** on the Linux host the agent's state is wiped, a new enrollment token is issued for the same server, the
new agent enrolls into the same record (still one server), runs work, and the server's history is kept. Control-plane replacement is a
restore into an empty data directory and a start (real processes); agents reconnect by themselves because the
signing key is in the backup.

**Gaps:** the control-plane move was not done between two separate machines; the restored copy runs on the same host
in the test.

**Tests:** Linux test (step "Replacement"); real processes (restore into a new directory, start, serve).
