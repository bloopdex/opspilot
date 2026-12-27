# Troubleshooting

## Control plane

| Symptom | Cause and fix |
|---|---|
| systemd: `Start request repeated too quickly` (`start-limit-hit`) | More than 5 starts in 10 s, for example several restarts in a row during an upgrade or a restore. Find the cause in `journalctl -u opspilot-server`, then `sudo systemctl reset-failed opspilot-server` and start it again. |
| `refusing to serve plain HTTP on 0.0.0.0:8080` | Non-loopback address without TLS. Use `--tls-cert/--tls-key`, or `--behind-proxy --public-url https://…` behind an HTTPS proxy ([configuration.md](configuration.md#remote-access)). |
| `unknown_host`: "this server does not answer to that host name" | The `Host` header is not the public URL's host. Add the name with `--allowed-hosts`. |
| Lost the setup token | It is printed at every start while no account exists. Restart the server and read its output again. |
| Locked out of every admin account | On the server: `echo 'a-new-long-password' \| opspilot-server reset-password --data-dir /var/lib/opspilot-server --user admin` (add `--create-admin` to create one). This unlocks and enables the account and ends its sessions. |
| "state database version N is newer than this server" | You started an older binary on a newer database. Run the newer version, or restore the backup taken before upgrading ([upgrading.md](upgrading.md)). |
| `/readyz` returns 503 | The database cannot be opened or queried. Check disk space and permissions on the data directory. |
| `warning: cannot make … private` at start (4.1) | The account running the server does not own its data directory, so it cannot restrict it. Make the service user the owner (systemd's `StateDirectory=` does), or restrict it yourself: `chmod 700` on Unix, an ACL for SYSTEM, Administrators and the service account only on Windows. |
| Fails to start after the 4.1 upgrade: `Permission denied` on a TLS key | The service user is now `opspilot-server`. Give it read access to the key (`chown root:opspilot-server key.pem; chmod 640 key.pem`). |
| `backup`: `cannot read …/state.db: Permission denied` | Run it as the user that owns the data directory: `opspilot` before the restart that completes a 4.0 → 4.1 upgrade, `opspilot-server` after it. |
| `backup`: `Permission denied` after the 4.1 upgrade | The backup directory belongs to the old user: `sudo chown -R opspilot-server: /var/backups/opspilot`. |
| `install-server.sh: first installation: pass --public-url https://…` | No `/etc/opspilot/server.env` yet: name the URL users open at the HTTPS proxy. |
| `install-server.sh: systemd is not running on this host` | Use the container ([installation.md](installation.md)) or start the binary yourself. |
| An operator gets 403 "an automation runs when this check fails" (4.1) | That check is watched by an automation's alert rule: an admin changes or deletes it. |
| Verification: "the anchor's record is gone" | Records were removed from the end of the audit log after the anchor was noted (or the anchor is from another installation): investigate; restore a backup if needed. |
| Verification: "the anchor does not match" | The log was rewritten from that record on and its chain recomputed, or the anchor was copied wrongly: compare with the anchor in a backup manifest or the service log. |

## Agents

| Symptom | Cause and fix |
|---|---|
| `enroll` fails: "the enrollment token is unknown, already used or expired" | Tokens last 15 minutes and work once. Create a new one (Enroll agent). |
| `plain http:// is accepted only for a control plane on this machine` | Use the `https://` public URL. |
| TLS error on enroll or run | The control plane's certificate is not trusted. Use a public CA, or pass `--ca-file` at enrollment. |
| `install-agent.sh: not a service unit name` | A service argument holds characters a unit name cannot (spaces, commas, quotes…). Pass plain names such as `nginx.service`. |
| `warning: cannot make … private` at agent start (4.1) | The agent's account does not own its state directory. `install-agent.sh` creates it owned by `opspilot`; on Windows set the ACL yourself (SYSTEM, Administrators, the service account). |
| Server stays **Enrolled, not seen** | The agent is not running (`systemctl status opspilot-agent`, `journalctl -u opspilot-agent`) or cannot reach the URL. |
| Server goes **Stale/Offline** | No heartbeat for 45 s / 3 minutes: network, agent stopped, or host down. The agent retries with backoff (up to 30 s). |
| 401 `clock_skew` on every request | The host clock is more than 5 minutes off. Enable NTP (`timedatectl set-ntp true`). |
| Agent exits with code 3 and does not restart | It was revoked, or the control plane no longer knows it (for example after a database restore from before its enrollment). Enroll it again. Remove `/var/lib/opspilot/identity.json` first. |
| Agent exits with code 2 | Invalid `agent.toml`. Run `opspilot-agent check-policy` for the exact error. |
| An action is not offered on the server page | The agent's policy does not allow it. Check `execution.allow`, `services.allowed`, `[[logs]]`, `[[commands]]`; the next heartbeat (≤ 15 s) updates the page. |
| `service.restart` fails with `sudo: a password is required` | Add the sudoers line for that service ([configuration.md](configuration.md#services)). |
| `sudo: effective uid is not 0` / `no new privileges` | The unit still has `NoNewPrivileges=yes`. `systemctl edit opspilot-agent`, add `[Service]` `NoNewPrivileges=no`, restart. |
| `logs.tail` on a journald source returns nothing or permission denied | Add the `opspilot` user to `systemd-journal`, then restart the agent. |
| `logs.tail` on a file: permission denied | The `opspilot` user cannot read the file. Grant read access (for example group `adm` on Debian/Ubuntu). |

## CLI

| Symptom | Cause and fix |
|---|---|
| `…: use https:// (plain http:// only for a control plane on this machine)` (exit 2, 4.1) | The CLI sends passwords and tokens: use the public `https://` URL. |
| `cannot reach …` with a certificate error | A private CA: pass `--ca-file ca.pem` (or `OPSPILOT_CA_FILE`) once at `opspilot login`; it is stored. |
| Exit 3 with a token that used to work | The token expired, was revoked, or (4.1) your password was changed or reset: `opspilot login` again. |

## Executions

| Status | Meaning |
|---|---|
| **Rejected by agent** | The host refused it. The error names the reason (class not allowed, service not allowed, bad signature, expired). |
| **Expired in queue** | The agent did not take it within 10 minutes. It never ran. |
| **Lost** | The agent took it but no result came back by the deadline. It may have run: check the host. A late result still updates the record. |
| `423 emergency_stop` | The emergency stop is engaged (Settings). |
| `428 confirmation_required` | Disruptive action without the server name typed (`--confirm` in the CLI). |
| `403` "need the admin role" | Your role is below the class's minimum (Settings → Who may run what). |
| `409 not_allowed_by_agent` | The agent does not advertise this action, service, log source or command. |

## Getting help

Open an issue with the version (`opspilot-server --version`, `opspilot-agent --version`), what you did, what you
expected and the relevant log lines. **Remove tokens, host names and IP addresses you consider private.** For
security issues, follow [SECURITY.md](../SECURITY.md) instead.
