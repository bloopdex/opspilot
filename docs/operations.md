# Operations

Day-to-day use of OpsPilot from the dashboard and the CLI.

## Roles

| Role | Can |
|---|---|
| viewer | See servers, metrics, checks, executions and their output. Cannot execute or change anything. |
| operator | Also request observe and operate actions (by default), run procedures, approve requests that need the operator role, manage checks, alert rules, incidents and resources, cancel queued executions and runs |
| admin | Also disruptive actions (by default), add/delete servers, enroll and revoke agents, procedures, automations, users, policy, emergency stop, audit log |

Admins manage users under **Users**: create, change role, disable, unlock or reset a password. A reset forces a
password change at the next sign-in.

## The overview

**Overview** answers "is everything healthy, what is running, what failed":

- **Needs attention**: servers whose agent is stale or offline, with failed services, a disk at 90 % or more, or
  memory at 95 % or more. Each reason is listed.
- **Failing checks**: checks that are down, with the last error and since when.
- **Running and queued**, and **Failed in the last 24 hours** (failed, rejected, timed out, lost, expired).
- **Firing alerts** and **open incidents** (2.0), and a banner when requests wait for approval or runs are in
  progress.
- A banner while the emergency stop is engaged.

`opspilot status` prints the same information.

## Servers and agents

- **Add server** (admin): a name (letters, digits, `.`, `_`, `-`). You type this name again to confirm disruptive
  actions, revocation and deletion.
- **Enroll agent** (admin): shows a one-time command. A new token replaces any unused one.
- **Status**: online, stale (no heartbeat for 45 s), offline (3 minutes), revoked, enrolled (not seen yet) or no
  agent.
- **Metrics**: 1 h, 6 h and 24 h come from raw samples (one every 15 s, kept 48 h). 7 d and 30 d come from 5-minute
  rollups (kept 30 days). Gaps in a line mean the agent did not report.
- **Revoke agent** (admin, typed confirmation): the key stops working at once and the agent exits. Queued jobs are
  cancelled. Enroll again to replace it.
- **Delete** (admin, typed confirmation): removes the server, its agent identity and metrics, and cancels queued
  jobs. Execution history is kept.

## Running an action

On a server's page, **Run an action** offers only what that server's agent advertises. To offer more, change its
`agent.toml`.

1. Choose the action and its parameters. Services, log sources and commands come from the host's policy.
2. Optionally give a **reason**. It is stored with the execution and in the audit log.
3. **Observe** actions run on **Run**. **Operate** actions show a review of exactly what will be requested.
   **Disruptive** actions also need the server name typed.
4. The execution page follows the job: queued → running → result. It shows output, exit code, duration, and the
   control plane's decision (`allowed: operate action; role operator ≥ required operator`).

From the CLI:

```sh
opspilot exec web-01 logs.tail source=nginx-error lines=100
opspilot exec web-01 service.restart unit=nginx.service --confirm web-01 --reason "config reload failed"
opspilot exec web-01 command.run name=disk-usage args.dir=postgresql
```

### Reading the outcome

| You see | What to do |
|---|---|
| **Rejected by agent** | The host's policy refused it, or the signature did not verify. The error says which. Nothing ran. |
| **Expired in queue** | No agent took it in 10 minutes (the agent was offline). Nothing ran. |
| **Lost (outcome unknown)** | The agent took it but never reported back. **It may or may not have run.** Check the host before retrying. |
| **Timed out** | It ran too long and was killed. Partial effects are possible. |
| **Failed** | It ran and returned an error or a non-zero exit code. Read stderr. |

A queued execution can be cancelled. A running one cannot: it finishes or times out.

## Checks

**Checks → New check** (operator):

- **HTTP**: a URL. Up means the expected status (default any 2xx/3xx) and, optionally, a body substring. Redirects
  are not followed.
- **TCP**: `host:port`. Up means a connection was accepted.
- Interval 10 s – 24 h; timeout 1–60 s and shorter than the interval.

A check is **down** after two failures in a row, and **up** again after one success. Status changes are written to
the audit log. **Check now** runs it at the next scheduler tick. **Pause** stops it without deleting history. The
detail page shows availability and average latency for 1 h to 30 days.

Checks run **from the control plane**. To test something only a server can reach, use the `check.http` /
`check.tcp` actions on that server (allowed by `[network_checks] enabled = true` in its policy).

## Procedures and runs (2.0)

A procedure is a named, versioned list of steps. Each step names a server, an action and its parameters, and may set
`when` (`success`: only if every earlier step succeeded, the default; `failure`: only after a failure, for
diagnostics; `always`), `retries` (0–5) with `retry_delay_secs`, and `timeout_secs`: how long to wait for the
agent before the step fails.

1. **Procedures → New procedure** (admin): paste the steps as JSON. Saving checks every step. Editing saves a new
   version; earlier versions stay readable.
2. On the procedure's page, **Review run…** shows the plan: each step, its class, and whether you may start it. With a
   disruptive step you type the procedure's name.
3. The run's page shows every event: started, succeeded, retry, failed, skipped (and why), with links to each
   execution. **Cancel** stops further steps; a step's job the agent has not taken is withdrawn.

From the CLI: `opspilot procedures apply file.json`, `opspilot procedures run NAME --dry-run`, then without
`--dry-run` ([cli.md](cli.md#procedures)).

## Approvals (2.0)

If a class or a procedure needs a second person, the request lands in **Approvals** instead of running. Another
user with the required role approves (it runs at once) or rejects it. Requests expire after one hour.

## Alerts and incidents (2.0)

**Alerts → New rule** (operator): a metric above or below a threshold for a duration, a check that is down, or an
agent that is offline; on one server or every server. Rules are evaluated every 15 s. Each rule fires once per
server or check until the condition clears. A rule can open an incident, or add to the open incident of the same
rule and subject.

**Incidents**: severity (minor, major, critical), status (open, acknowledged, resolved) and a timeline of alerts,
notes, executions and runs. Link an execution or a run to an incident when you start it.

**Resources** (operator): applications, databases, caches, workers, external and other services, optionally on a
server and implemented by a unit, with "depends on" edges (cycles are refused). They explain what an action may
affect and fill an incident's affected resources.

## Automations (2.0)

**Automations** (admin) run a procedure on a schedule (every 5 minutes to 7 days) or when an alert rule fires. Each
one pins a procedure version, lists the classes it may run, and limits runs per hour. It is created disabled;
**Enable…** needs its name typed. When the procedure gets a new version, the automation stays on its version until
an admin moves it. Every start, skip and refusal is recorded in `last_result` and the run.

## Emergency stop

**Settings → Engage emergency stop** (admin) halts all execution: new requests get HTTP 423 and queued jobs stay in
the queue. Use it when something is going wrong and you need everything to stop now. **Resume execution…** (type
`resume`) restarts dispatching. Queued jobs that have not expired are then delivered. Monitoring and checks continue
throughout.

## Audit log

**Audit log** (admin) lists security-relevant events, newest first. See [security.md](security.md#audit-log).

## Housekeeping

The control plane runs a background tick every 5 s: it expires queued jobs, marks overdue dispatched jobs as lost,
rolls up metrics every 5 minutes and deletes old data (raw metrics older than 48 h, rollups older than 30 days, check
results older than 30 days). Runs advance every 2 s and alert rules are evaluated every 15 s. Nothing needs to be
scheduled externally.
