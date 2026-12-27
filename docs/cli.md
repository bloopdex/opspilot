# CLI (`opspilot`)

The CLI talks to the control plane's [HTTP API](api.md) with an API token. Every command accepts `--json` (machine
output), `--url` and `--token` (or `OPSPILOT_URL` / `OPSPILOT_TOKEN`), and `--ca-file` (`OPSPILOT_CA_FILE`, 4.1):
a PEM file with the CA to trust instead of the built-in web roots, for a control plane with a private CA. `login`
stores the URL and the CA file's path.

The URL must be `https://`, or `http://` to this machine only (`127.0.0.1`, `[::1]`, `localhost`): the CLI sends
passwords and tokens (4.1; exit 2 otherwise).

## Signing in

```sh
opspilot login --url https://ops.example.org --username alice          # prompts for the password
echo "$PW" | opspilot login --url … --username ci --password-stdin --days 30
opspilot config                                                          # shows the config file (the token is masked)
opspilot logout                                                          # deletes the token on the server and locally
```

`login` signs in, creates an API token named after this machine (`--days`, default 90), signs the session out and
stores the URL and token in the config file ([configuration.md](configuration.md#cli)). The password is never stored.

## Commands

| Command | Does |
|---|---|
| `opspilot status` | Servers needing attention, failing checks, firing alerts, open incidents, pending approvals, running and failed executions, emergency stop |
| `opspilot servers list` | Servers with agent status, CPU, memory, fullest disk |
| `opspilot servers show <server>` | One server: facts, metrics, services, capabilities |
| `opspilot servers add <name> [--description …] [--label k=v]` | Register a server (admin) |
| `opspilot servers enroll <server>` | Print a one-time agent enrollment command (admin) |
| `opspilot servers revoke <server> --confirm <name>` | Revoke the server's agent (admin) |
| `opspilot servers rotate-key <server>` | Ask the server's agent to replace its key at its next heartbeat (admin, 3.0) |
| `opspilot actions` | The action catalog with classes and parameters |
| `opspilot exec <server> <action> [key=value …] [args.<name>=value …]` | Request an action and wait for the result |
| `opspilot executions list [--server …] [--status …]` | Recent executions |
| `opspilot executions show <id>` | One execution with its decision and output |
| `opspilot executions cancel <id>` | Cancel a queued execution |
| `opspilot checks list` | Checks with status and latency |
| `opspilot checks add <name> --http <url> \| --tcp <host:port> [--interval <secs>]` | Add a check |
| `opspilot procedures list` | Procedures with their current version |
| `opspilot procedures show <procedure> [--at-version N]` | Steps of a procedure (name or id) |
| `opspilot procedures apply <file.json>` | Create a procedure, or save a new version of the one with that name (admin) |
| `opspilot procedures run <procedure> [--dry-run] [--reason …] [--confirm <name>] [--incident <id>] [--no-wait]` | Start a run and follow its events |
| `opspilot runs list \| show <id> \| cancel <id>` | Procedure runs |
| `opspilot approvals list [--all] \| approve <id> \| reject <id> [--note …]` | Requests waiting for a second person |
| `opspilot incidents list [--all] \| show <id>` | Incidents and their timelines |
| `opspilot incidents open <title> [--severity …] [--summary …] \| note <id> <text> \| ack \| resolve \| reopen <id>` | Work an incident |
| `opspilot alerts [--all]` | Firing alerts, or the history |
| `opspilot maintenance list` | Current, scheduled and recently ended maintenance windows (3.0) |
| `opspilot audit-verify [--anchor <id>:<hash>]` | Check the audit log's hash chain (admin, 4.0) and print its anchor; with `--anchor` (noted earlier), also check that record is still there unchanged, and say whether it is gone (records removed from the end) or has another hash (the log was rewritten). Exit 1 if the chain is broken or the anchor no longer matches |
| `opspilot maintenance start <name> [--server <server>] [--minutes N] [--block-automation] [--reason …]` | Start a window now on one server, or on everything (operator on their servers; a fleet-wide window and `--block-automation` need an administrator, whose windows block automations by default; 3.0) |
| `opspilot maintenance end <id>` | End a window now (operator, 3.0) |
| `opspilot report [--days 1–30]` | Availability, executions, runs and incident response times (3.0); `--json` for the full report |

Notification channels are managed in the dashboard (**Channels**) or the API: their URLs are secrets and are kept off
command lines and shell history.

`<server>` is a name or an id. Run `opspilot <command> --help` for every option.

### `exec`

```sh
opspilot exec web-01 system.info
opspilot exec web-01 logs.tail source=app lines=50
opspilot exec web-01 command.run name=disk-usage args.dir=postgresql --reason "disk alert"
opspilot exec web-01 service.restart unit=nginx.service --confirm web-01
opspilot exec web-01 service.start unit=nginx.service --no-wait          # prints the execution id
```

Parameters are `key=value`. Integer parameters are sent as numbers. Arguments of named commands are
`args.<name>=value`. The value is passed as one argv element on the host, never through a shell. `exec` waits until
the execution finishes, then prints stdout, stderr and the outcome. Disruptive actions need `--confirm` with the
server name.

If the action needs a second person's approval, `exec` prints the approval request and exits 1 (0 with `--no-wait`):
nothing has run yet. When a confirmation is missing, the error lists the resources the action may affect.

### Procedures

A procedure file is JSON: `{"name", "description"?, "requires_approval"?, "steps": [...]}`, with steps as in
[api.md](api.md#procedures-runs-and-approvals-20). Keep procedure files in version control and `apply` them.

```sh
opspilot procedures apply restart-app.json
opspilot procedures run restart-app --dry-run                 # the plan: each step, its class, can it start
opspilot procedures run restart-app --confirm restart-app --incident 12 --reason "5xx spike"
```

`run` follows the run's events until it ends and exits 0 only if it succeeded. A run held for approval exits 1 (0
with `--no-wait`).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (for `exec`: the action succeeded) |
| 1 | The operation did not succeed: failed, rejected, timed out, lost, expired or cancelled |
| 2 | Usage or validation error, refused by the agent's advertised policy, emergency stop, missing confirmation |
| 3 | Not signed in, token expired or revoked, or your role is not allowed to do this |
| 4 | Server or network error |

Scripts can rely on these codes, and on `--json` for output.
