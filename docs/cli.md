# CLI (`opspilot`)

The CLI talks to the control plane's [HTTP API](api.md) with an API token. Every command accepts `--json` (machine
output), `--url` and `--token` (or `OPSPILOT_URL` / `OPSPILOT_TOKEN`).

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
| `opspilot status` | Servers needing attention, failing checks, running and failed executions, emergency stop |
| `opspilot servers list` | Servers with agent status, CPU, memory, fullest disk |
| `opspilot servers show <server>` | One server: facts, metrics, services, capabilities |
| `opspilot servers add <name> [--description …] [--label k=v]` | Register a server (admin) |
| `opspilot servers enroll <server>` | Print a one-time agent enrollment command (admin) |
| `opspilot servers revoke <server> --confirm <name>` | Revoke the server's agent (admin) |
| `opspilot actions` | The action catalog with classes and parameters |
| `opspilot exec <server> <action> [key=value …] [args.<name>=value …]` | Request an action and wait for the result |
| `opspilot executions list [--server …] [--status …]` | Recent executions |
| `opspilot executions show <id>` | One execution with its decision and output |
| `opspilot executions cancel <id>` | Cancel a queued execution |
| `opspilot checks list` | Checks with status and latency |
| `opspilot checks add <name> --http <url> \| --tcp <host:port> [--interval <secs>]` | Add a check |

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

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (for `exec`: the action succeeded) |
| 1 | The operation did not succeed: failed, rejected, timed out, lost, expired or cancelled |
| 2 | Usage or validation error, refused by the agent's advertised policy, emergency stop, missing confirmation |
| 3 | Not signed in, token expired or revoked, or your role is not allowed to do this |
| 4 | Server or network error |

Scripts can rely on these codes, and on `--json` for output.
