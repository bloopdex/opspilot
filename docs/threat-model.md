# Threat model

OpsPilot executes actions on real servers. This document defines what is trusted, what is not, and which control
answers which threat. The tests behind the controls are listed in [development.md](development.md#tests) and named
in the security review sections below.

## Assets

- **A1** The ability to execute actions on managed servers.
- **A2** Control-plane state: users, sessions, API tokens, agent keys, the server signing key, audit log.
- **A3** Data agents return: metrics, process lists, log excerpts, command output.
- **A4** Availability of the control plane and of managed services.

## Trust boundaries

```
 Browser / CLI ──(B1: HTTPS, session or API token)──> Control plane ──(B2: HTTPS, signed requests)──> Agent
                                                          │                                           │
                                                     state.db (B3)                        local policy file (B4)
                                                                                           OS (B5: service manager, files)
```

- **B1** Operators to the control plane: authenticated per request; role + policy decides.
- **B2** Agents to the control plane: the agent always initiates; both directions are authenticated with Ed25519
  signatures independent of TLS.
- **B3** The control plane's database and key files: protected by file permissions.
- **B4** The agent's policy file (`agent.toml`): owned by root, read-only to the agent. **The control plane cannot
  change it.** It is the last authorization step before anything executes.
- **B5** The agent process runs as an unprivileged user; privileged actions go through narrowly scoped sudo rules
  the host owner writes.

## Threats and controls

| # | Threat | Controls |
|---|---|---|
| T1 | **Compromised control plane** issues malicious jobs | Agent-side policy (B4): only actions, services, log sources and commands the host owner listed can run; typed parameters validated again on the agent; no shell; agent runs unprivileged. A compromised control plane can do at most what every host allowed. |
| T2 | **Compromised agent** attacks the control plane or other hosts | Each agent has its own key; it can only read jobs addressed to it and post results for its own jobs; results are size-limited and rendered as text (no HTML); revocation is immediate. An agent cannot address another server. |
| T3 | **Stolen operator credentials** | Argon2id hashes, lockout after 5 failures, rate limits, session idle/absolute expiry, API tokens hashed with expiry and revocation, disruptive actions can require a second person's approval. |
| T4 | **Unauthorized operator** (insufficient role) | Server-side role check on every request; actions classified observe/operate/disruptive with minimum roles; policy evaluated on the server at request time and again at dispatch. |
| T5 | **Malicious automation definition** | Automation runs only with an explicit policy that names allowed action classes; disruptive automation is off by default; rate limits and cooldowns per trigger; every automated execution is attributed to its policy. (v2) A maintenance window that blocks automations, or covers every server, needs an administrator; only its creator or an administrator ends it. (3.0) |
| T6 | **Replay of operational requests** | Agent requests carry timestamp + nonce, signed; the server rejects stale timestamps (±300 s) and reused nonces. Jobs carry a unique id and an expiry, signed by the control plane; the agent records executed job ids and refuses repeats and expired jobs. |
| T7 | **Agent impersonation** | Enrollment needs a one-time, 15-minute, hashed token bound to one server record; the agent's private key never leaves the host; every request is signed. Re-enrollment replaces the key and is audited. An administrator can rotate an agent's key: the agent proves the new key with the current one, and the change is audited with its address (3.0). |
| T8 | **Network interception** | TLS required off loopback (startup refuses plain HTTP on a public address); signatures protect integrity even behind a TLS-terminating proxy; agent can pin a CA file. |
| T9 | **Malicious procedure / action parameters** | Parameters are typed and validated against per-action schemas (unit names, log source names, integer ranges); `command.run` uses argv arrays from the agent's policy with per-parameter regexes; no string is ever passed to a shell. |
| T10 | **Privilege escalation** inside OpsPilot | Role changes are admin-only and audited; the last admin cannot be demoted or disabled; approvals cannot be granted by the requester. |
| T11 | **Audit tampering** | Audit rows are append-only through the API (no update/delete endpoints). Since 4.0 each record carries a hash chained to the one before; `verify-audit` names the first record changed, inserted or removed, and the head is printed at every start and kept in every backup manifest, so a rewritten chain or a removal at the end shows against an earlier head ([ADR-014](adr/014-audit-chain-and-backups.md)). |
| T12 | **Unauthorized infrastructure access** via OpsPilot as a pivot | No interactive shell, no file upload, no arbitrary URLs from agents (HTTP checks from agents only if the agent policy allows them; response bodies never returned); emergency stop halts all execution. |
| T13 | **Web attacks** (XSS, CSRF, clickjacking, DNS rebinding) | React escaping, strict CSP (`script-src 'self'`), SameSite=Strict HttpOnly cookie + CSRF header token, Origin check, Host allow-list, `frame-ancestors 'none'`. |
| T14 | **Path traversal** | Static file server resolves component-wise; log sources are names mapped by the agent policy, never paths from the network. |
| T15 | **SSRF from control-plane checks** | Checks are created by operators only. Cloud metadata addresses (169.254.0.0/16, 100.100.100.200, 192.0.0.192, fd00:ec2::/32, and their IPv4-mapped, IPv4-compatible and NAT64 spellings) are refused **in the resolver the HTTP client connects through**, so DNS rebinding between a check and the connection cannot bypass it. Redirects are not followed; response bodies are not stored. Agent-side checks use the same guard and are off by default. |
| T16 | **Resource exhaustion** | Request rate limits per client, body size limits, output size caps on the agent (64 KiB per stream), execution timeouts with process kill, bounded long-poll. |

## Emergency mechanisms

- **Emergency stop** (admin): a single flag in state. While set, no job is dispatched, queued jobs are held,
  procedures pause; the dashboard shows a red banner. Audited.
- **Agent revocation** (admin): the agent's key is marked revoked; its next request gets 401 and it stops polling.
  Pending jobs for it are cancelled.
- **Local kill switch** on a host: `execution.enabled = false` in `agent.toml` makes the agent refuse all
  non-observe actions regardless of the control plane.

## Residual risks (accepted, documented)

- A compromised control plane can still run every action the hosts allow, and read observations. Hosts should
  allow only what they need.
- The control plane signing key is stored on disk next to the database; an attacker with file access to the
  control plane host can sign jobs. Mitigated by B4, not prevented.
- Clock skew greater than 5 minutes breaks agent authentication; documented in troubleshooting.
- The agent-request nonce table is in memory. For up to 5 minutes after a control-plane restart, a request captured
  before the restart could be replayed. Capturing one requires breaking TLS. A replayed poll could claim a job, which
  the real agent then never runs (it becomes `lost`), but it cannot make anything run.
- Viewers can read the output of every execution. Do not pass secrets as command arguments, and do not define
  commands that print secrets.
- Five failed sign-ins lock an account for 15 minutes. Anyone who knows a username can lock it (a denial of service,
  not access). The emergency recovery is `opspilot-server reset-password` on the host.
- Behind a reverse proxy (`--behind-proxy`), the client address comes from `X-Forwarded-For`. If the server is also
  reachable directly, a client can spoof that header and evade per-address rate limits. Bind to loopback or a
  private interface when behind a proxy.
- On Windows, a timed-out command's own child processes are not killed (no job object yet). On Unix, the whole
  process group is killed.

- An operator who can create alert rules can make noise (incidents, firing alerts) but cannot start anything: only an
  admin-made automation runs on an alert, and its rule is then admin-only.
- During an emergency stop, procedure steps fail to queue (with retries) instead of pausing. If the stop is lifted
  during a retry delay, a `when: failure` step (for example diagnostics) may then run. Cancel runs before lifting a
  stop if that matters.
- The alert pass holds the database lock while it evaluates all rules (at most 500); a very large fleet with many
  fleet-wide rules slows the API during the pass. Lists of procedures, automations, rules and resources are not paged.

- Key rotation is not a remedy for a stolen agent key: whoever holds the current key sees the rotation request too
  and can answer it first (the real agent is then cut off, which shows). For a suspected leak, revoke and re-enroll.
- Group limits are checked when a run starts and on every read, but a run already going is not stopped when a user's
  groups change. Procedure steps show the names of servers outside the user's groups.
- A maintenance window that blocks automations stops new automation runs; steps of a run already going continue.
- Sealed channel URLs are not bound to their channel: someone who can write `state.db` can swap two channels' URLs.
  They can do more than that already.
- Notifications are delivered at least once: a crash between sending and recording repeats one.
- A 2.x agent ignores a rotation request, which then stays pending (the dashboard shows "Key rotation pending")
  until the agent is upgraded or re-enrolled.
- A restore trusts the backup: the manifest is not signed, so whoever can write the backup can change the database,
  rebuild its chain and fix the sums. Keep backups where only administrators can write.
- When `reset-password` runs while the server writes, an audit record can be lost (reported on stderr); the chain
  does not fork.
- The audit chain has no key: someone who can write `state.db` can recompute it from the record they change. Only a
  head noted outside the database (service log, backup manifest) shows that. Ship the service log off the host.
- A missing `secrets.key` is replaced at start; the server then warns on every start that channel URLs cannot be
  read, until the key is restored or the URLs are entered again.

- An automation keeps running after the admin who created it is demoted or disabled: automations are admin-owned
  records, not acting on their creator's rights. Review automations when an admin leaves.
- An operator can change a check that a procedure's `wait_for_check` step waits for (only checks behind an
  automation's alert rule are admin-only, 4.1), which can make a wait end early. Procedure runs by people still need
  the step's own authorizations.
- A state directory that the running account does not own cannot be made private (a warning at start, 4.1); its
  owner set its permissions.
- Checks and notifications connect directly (no proxy, 4.1); where outbound traffic must pass a proxy, they fail
  rather than bypass the address guard.

## Security review (4.1)

An independent review (2026-12-27) of the whole repository after the 4.0.0 release, read against the code and with
two findings reproduced as failing tests, found no way around the two authorizations, the signatures, the replay
protection, the ledger or the agent policy. It confirmed these issues, all fixed before 4.1.0 with regression tests
(`post_4_0_review_findings_stay_fixed`, `credentials_go_over_plain_http_only_to_this_machine`,
`checks_ignore_proxy_variables`, `a_restricted_directory_is_private_and_still_usable`, and the Linux installation test,
which checks that the agent user cannot read the control plane's key):

| # | Severity | Issue | Fix |
|---|---|---|---|
| 1 | High | The control plane and the agent ran as the same Unix user (`opspilot`): an agent on the control plane's host, and every command it runs, could read `signing.key` and sign jobs for the whole fleet (and read the setup token in the journal) | The control plane runs as `opspilot-server`; `install-server.sh` creates it; systemd re-owns the data directory |
| 2 | High | An operator could retarget, disable or delete the check an admin's automation watches (deleting it deletes the rule and the automation), which the 2.0 fix guarded only at the rule | Changing or deleting such a check needs the admin role |
| 3 | Low-medium | Incident timelines showed group-limited users execution and alert events on servers outside their groups | Those events are filtered by the user's groups |
| 4 | Low-medium | On Windows, `agent.key` in `%ProgramData%` was readable by every local user | The agent, the control plane and backups give their directories an owner-only ACL (0700 on Unix) |
| 5 | Low | A group-limited operator could create, change and delete resources and dependency edges on servers outside their groups, changing the impact other users see | Both the current and the new server must be within the user's groups |
| 6 | Low | API tokens survived a password change or reset | Both end the user's API tokens |
| 7 | Low | The CLI sent passwords and tokens over `http://` to any host | Plain `http://` only to this machine |
| 8 | Low (plausible) | With `HTTPS_PROXY` set, checks went through the proxy, which resolved the host: the metadata guard never saw the address | Checks and notifications ignore proxy variables |
| 9 | Low (plausible) | `state.db` was created with the default umask when the server ran outside systemd | The data directory is made 0700 at start |

Also from this cycle: `install-agent.sh` refused nothing it put into sudoers lines (`'nginx.service, /bin/sh'` would have
become a root shell for whoever pasted the printed lines): service names must now be plain unit names.

## Security review (4.0)

An independent review (2026-12-27) of the 4.0 code (audit hash chain, backup and restore, the verification endpoint)
found no way to fork, skip or falsely clear the audit chain beyond its documented limit (no key), and confirmed that
restore cannot write outside the data directory, that `VACUUM INTO` takes its path as a bound parameter, and that the
lock holds. It confirmed these issues, all fixed before 4.0.0, with tests (`a_backup_restores_into_an_empty_or_used_directory`,
`a_damaged_or_changed_backup_is_refused_and_changes_nothing`, `a_broken_audit_chain_does_not_stop_a_backup`,
`the_audit_log_is_a_hash_chain`, `the_audit_chain_is_verified_over_the_api`):

| # | Severity | Issue | Fix |
|---|---|---|---|
| 1 | Medium | A restore that failed partway left the data directory half-replaced; the next start would then create new keys | The backup is staged and checked first; the swap moves everything back on failure and names what it kept |
| 2 | Medium | One broken audit record stopped every later backup, and left a partial backup | Backups go on, warn, and record the break in the manifest; restoring one needs `--accept-broken-audit`; a failed backup removes what it wrote |
| 3 | Medium-low | The backup's database and manifest were created with default permissions, and a failed chmod of the directory was ignored | Both are written owner-only, and a failed chmod is an error |
| 4 | Low-medium | Checking against an earlier head was documented but not possible with the tools | Anchors (`<id>:<hash>`): printed at start, by verification and in manifests; `--anchor` / `?anchor=` checks one |
| 5 | Low | Two restores in the same second shared a `pre-restore` directory | Each gets a new directory |
| 6 | Low | A file system without locks would stop the server from starting, with a misleading message | Only a held lock refuses; otherwise a warning |
| 7 | Low | Verification loaded the whole log into memory, any number at a time | Rows are streamed; one verification at a time (409); a busy timeout |
| 8 | Low | Two documented commands could not work as written (`/root` for the service user; restoring with `exec` in a running container) | Corrected |

Also from the review: a failed COMMIT of an audit record no longer leaves the shared connection inside a transaction,
and a restore refuses a database containing triggers or views.

## Security review (3.0)

An independent review (2026-12-27) of the 3.0 code (notification channels, maintenance windows, correlation, group
limits, key rotation, certificate checks, reports) confirmed that channel URLs never leave the server, that the
main endpoints apply group limits, that rotation needs the current key and an administrator's request, that the
certificate parser has no panic path and that CSV exports neutralise formulas. It confirmed these issues, all fixed
before 3.0.0, with tests (`review_findings_stay_fixed`, `a_trickling_server_cannot_hold_the_probe`,
`notifications_reach_channels_and_maintenance_quiets_alerts`, `each_kind_gets_its_own_format`):

| # | Severity | Issue | Fix |
|---|---|---|---|
| 1 | High | Maintenance windows ignored group limits; any operator could put the whole fleet in maintenance, block an admin's automations, or end an admin's window mid-change | Fleet-wide windows and `block_automation` need an administrator; a limited user names a server or group of theirs; only the creator or an administrator ends a window; lists are filtered |
| 2 | High | The TLS expiry probe had no overall deadline: a server sending its certificate a byte at a time could hold a worker for days (and, with many checks, the blocking pool) | Every read and write gets only the time left before one deadline; at most 1000 checks |
| 3 | Medium | An agent dropped its unconfirmed new key on any refusal (a clock-skew 401 at boot), and could be locked out if the server had stored it | The new key is dropped only when the server says the signature is wrong |
| 4 | Medium | Alert rules ignored group limits | A limited user creates, changes and deletes only rules on their servers, and sees only those |
| 5 | Medium-low | Incident details listed alerts and executions from servers outside the user's groups | Both lists are filtered |
| 6 | Medium-low | Correlation could file a critical alert under a minor incident | Joining raises the incident's severity, noted in its timeline |
| 7 | Low | A policy change could be half-saved, without an audit entry, when a later field was refused | One transaction |
| 8 | Low | One unreachable channel (10 s timeout each) delayed every notification in a pass | A channel that fails is skipped for the rest of the pass |

Hardening from the same review: the rotation audit entry records the agent's address; `GET /channels` needs the
operator role; the notification log is filtered by group; Slack text is escaped; the server warns at start when
channel URLs cannot be read with `secrets.key`.

## Security review (2.0)

An independent review (2026-12-27) of the 2.0 code (procedures, runs, approvals, automations, alerts, incidents,
resources) confirmed that every path to an execution re-checks the emergency stop, the catalog and the agent, that
approvals cannot be self-approved or decided twice, and that automations are admin-only with enforced limits. It
confirmed these issues, all fixed before 2.0.0, with tests (`authority_cannot_be_borrowed_or_doubled`,
`runs_continue_after_a_restart`):

| # | Severity | Issue | Fix |
|---|---|---|---|
| 1 | High | An operator could edit an alert rule an admin's automation used, and so run the automation (with its disruptive steps) on demand; deleting the rule deleted the automation | Changing or deleting a rule used by an automation needs the admin role |
| 2 | High | A step timeout failed the step even after the agent had taken the job, so a retry (or a failure step) ran alongside the original | Only a job still queued is given up; a taken job runs to its own end |
| 3 | Medium | A crash between queueing a step and recording it would queue the step again | The next tick adopts the unrecorded execution |
| 4 | Medium | Enabling an automation had no server-side typed confirmation | `confirm` with the automation's name is required to enable it (API and dashboard) |
| 5 | Low | Granted approvals and later run steps did not re-check the requester's account and role, or a class that changed since | Both are re-checked; a class outside what was authorized is refused |
| 6 | Low | A held request named a server id, which can be reused after a delete | The server name is stored with the request and compared at approval |
| 7 | Low | Unlimited alert rules, each evaluated under the database lock | At most 500 rules |

## Security review (1.0)

An independent review (2026-12-27) of the agent, the policy, the protocol and the API found no way to bypass the
two authorizations, the signatures or the at-most-once ledger. It confirmed six issues, all fixed before 1.0.0:

| # | Severity | Issue | Fix |
|---|---|---|---|
| 1 | High | HTTP checks resolved the host twice (check, then connect): DNS rebinding could reach a metadata service, with `body_contains` as an oracle | The address guard runs in the HTTP client's resolver; the blocklist covers more metadata addresses and spellings |
| 2 | Medium | Agent `check.http` had no metadata guard; agent `check.tcp` missed IPv4-mapped addresses | One guard in `opspilot-core`, used by the server and the agent |
| 3 | Medium | A command leaving a background process with its output open hung the job (and could fill all four job slots) | Output pipes are drained for at most 5 s after exit; job slots are released even on panic |
| 4 | Medium-low | Job ids were not validated: a forged or compromised control plane could name spool files outside the spool | Ids must match `job_` + 32 hex digits; only verified jobs enter the ledger |
| 5 | Low | The host's per-command `timeout_secs` was not applied by the agent | The shorter of the job's and the host's timeout applies |
| 6 | Low | The loopback check for plain-HTTP enrollment searched the URL text | The URL is parsed and its host compared exactly |

Also hardened: one-pass argument substitution (a value containing `{other}` stays literal), journald units
validated like service names, and overflow-safe time arithmetic in signature checks.
