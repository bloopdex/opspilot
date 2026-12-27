# Configuration

## Control plane (`opspilot-server serve`)

Every setting is a flag or an environment variable. The systemd unit reads `/etc/opspilot/server.env`.

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--bind` | `OPSPILOT_BIND` | `127.0.0.1:8080` | Address and port to listen on |
| `--data-dir` | `OPSPILOT_DATA_DIR` | `opspilot-data` | State database (`state.db`) and job-signing key (`signing.key`) |
| `--web-dir` | `OPSPILOT_WEB_DIR` | none | The built dashboard (`web/dist`). Without it only the API is served. |
| `--tls-cert`, `--tls-key` | `OPSPILOT_TLS_CERT`, `OPSPILOT_TLS_KEY` | none | PEM files: serve HTTPS directly |
| `--behind-proxy` | `OPSPILOT_BEHIND_PROXY` | false | A reverse proxy terminates HTTPS in front of the server |
| `--public-url` | `OPSPILOT_PUBLIC_URL` | none | The URL users and agents use, e.g. `https://ops.example.com`. Used in enrollment commands. |
| `--allowed-hosts` | `OPSPILOT_ALLOWED_HOSTS` | none | More accepted `Host` names, comma separated |
| `--session-idle-minutes` | `OPSPILOT_SESSION_IDLE_MINUTES` | 30 | 5–1440 |
| `--session-max-hours` | `OPSPILOT_SESSION_MAX_HOURS` | 12 | 1–168 |

### Remote access

The server starts only in one of these three setups:

1. **Loopback** (`127.0.0.1` or `::1`): plain HTTP, for a trial or an SSH tunnel. Cookies are not marked `Secure`.
2. **Direct TLS**: `--tls-cert` and `--tls-key` with any bind address.
3. **Reverse proxy**: `--behind-proxy` and `--public-url https://…`. The proxy must forward `Host` and terminate
   HTTPS (see [`compose.yaml`](../compose.yaml) and [`deploy/Caddyfile`](../deploy/Caddyfile)).

Plain HTTP on a non-loopback address is refused at startup. Agents send signed requests, but sessions, passwords and
enrollment tokens need TLS.

### Outbound connections and proxies

HTTP, TCP and TLS checks (on the server and on agents) and notification deliveries connect directly. They ignore
`HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (4.1): through a proxy, the address guard that keeps checks away from
cloud metadata services could not see where the connection goes. The agent's own connection to the control plane
does use those variables.

### Execution policy (dashboard)

**Settings** (admins):

- *Who may run what*: the minimum role for each action class (observe, operate, disruptive). The defaults are
  operator, operator and admin. No class can be set below operator.
- *Emergency stop*: halts all execution ([security.md](security.md#emergency-stop)).

These settings live in the database. They survive restarts and are included in backups.

## Agent policy (`agent.toml`)

The agent reads `/etc/opspilot/agent.toml` (Windows: `%ProgramData%\OpsPilot\agent.toml`; override with
`--policy` or `OPSPILOT_POLICY`). The file belongs to the host: the control plane cannot change it. The agent reloads
it when it changes, and the next heartbeat reports the new capabilities. Unknown keys are errors. A missing file means
observe-only.

Check a file before deploying it:

```sh
opspilot-agent check-policy --policy /etc/opspilot/agent.toml
```

It prints exactly what the host will advertise, or the first error.

### `[execution]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false`: only observe actions run (local kill switch) |
| `allow` | `["observe"]` | Classes this host accepts: any of `observe`, `operate`, `disruptive` |

### `[services]`

| Key | Default | Meaning |
|---|---|---|
| `manager` | detected | `systemd`, `windows` or `none` |
| `sudo` | `false` | Run `systemctl` through `sudo -n` (the agent is not root) |
| `allowed` | `[]` | The only services that may be queried or controlled, e.g. `["nginx.service"]` |

With `sudo = true`, add one sudoers line per service, and let the agent's unit gain privileges through sudo.
`packaging/install-agent.sh <binary> nginx.service` prints both:

```
# /etc/sudoers.d/opspilot (visudo -f)
opspilot ALL=(root) NOPASSWD: /usr/bin/systemctl start nginx.service, /usr/bin/systemctl stop nginx.service, /usr/bin/systemctl restart nginx.service

# systemctl edit opspilot-agent
[Service]
NoNewPrivileges=no
```

`service.status` and the service list in heartbeats use `systemctl is-active`, which needs no privileges.

### `[network_checks]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Allow `check.http` / `check.tcp` to run from this host |

### `[[logs]]`

Named log sources for `logs.tail`. Each has a `name` and exactly one of:

- `file = "/var/log/nginx/error.log"`: the agent user must be able to read it. The last 4 MiB are read.
- `journald_unit = "myapp.service"`: the agent user must be in the `systemd-journal` group (the installer adds it).

### `[[commands]]`

Named commands for `command.run`.

```toml
[[commands]]
name = "disk-usage"                    # 1–64 of letters, digits, . _ -
argv = ["du", "-sh", "/var/lib/{dir}"] # argv[0] is a fixed program; {dir} is an argument
class = "observe"                      # observe | operate (default) | disruptive
timeout_secs = 30                      # 1–600 (default 30)
description = "Size of a directory under /var/lib"
args = { dir = "[a-z0-9_-]{1,32}" }    # every {placeholder} needs a pattern
```

- Patterns must match the **whole** value (they are anchored as `^(?:…)$`).
- A value is substituted into its argv element and passed as **one** argument, never through a shell. `;`, `|`,
  `$(…)` and spaces are ordinary characters.
- The class you set is what the control plane uses for its role check. Declare destructive commands `disruptive`.

## CLI

`opspilot login` stores the URL and an API token in `$XDG_CONFIG_HOME/opspilot/config.json` (Windows:
`%APPDATA%\opspilot\config.json`; override with `OPSPILOT_CONFIG`). The file is written with owner-only permissions.
`--url`/`--token` or `OPSPILOT_URL`/`OPSPILOT_TOKEN` override it. See [cli.md](cli.md).
