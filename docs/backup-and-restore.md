# Backup and restore

## What to back up

All control-plane state is in its data directory (`/var/lib/opspilot-server`, the `/data` volume in the container,
or `--data-dir`):

| File | Contains | If lost |
|---|---|---|
| `state.db` (+ `state.db-wal`, `state.db-shm` while running) | Users, servers, agent public keys, executions, checks, metrics, audit, policy | Everything is gone; every agent must be enrolled again |
| `signing.key` | The control plane's private job-signing key | **Agents pinned its public key at enrollment and reject jobs signed by any other key.** Every agent would need to be enrolled again. |

| `secrets.key` (3.0) | The key that encrypts notification channel URLs | Channels cannot send (their URLs cannot be decrypted); re-enter each channel's URL. Nothing else is affected. |

Back them up together. `signing.key` and `secrets.key` are secrets: store the backup where only administrators can
read it.

On agents, `/var/lib/opspilot` holds the agent's identity and private key. Backing it up is optional: a lost agent
identity is replaced by revoking and enrolling again. `/etc/opspilot/agent.toml` is configuration. Keep it with
the rest of your host configuration.

## Backing up (1.0)

1.0 has no built-in backup command; `opspilot-server backup` is planned for 4.0 ([ROADMAP.md](../ROADMAP.md)).

**Consistent copy with a short stop (simplest):**

```sh
sudo systemctl stop opspilot-server
sudo tar czf /root/opspilot-$(date +%F).tar.gz -C /var/lib opspilot-server
sudo systemctl start opspilot-server
```

Agents keep running during the stop. They retry heartbeats and resend results from their spool, so no result is
lost. Jobs queued during the stop are dispatched afterwards.

**Online copy** with the `sqlite3` tool, which takes a consistent snapshot while the server runs:

```sh
sudo sqlite3 /var/lib/opspilot-server/state.db ".backup '/root/opspilot-state.db'"
sudo cp /var/lib/opspilot-server/signing.key /root/opspilot-signing.key
sudo cp /var/lib/opspilot-server/secrets.key /root/opspilot-secrets.key   # 3.0 and later
```

Do not copy `state.db` alone with `cp` while the server runs: recent changes in the WAL file would be missing, or the
copy could be inconsistent.

**Container:**

```sh
docker compose stop opspilot
docker run --rm -v opspilot_opspilot-data:/data -v "$PWD":/backup busybox tar czf /backup/opspilot.tgz -C /data .
docker compose start opspilot
```

## Restoring

1. Stop the server.
2. Replace the data directory's contents with the backup (`state.db`, `signing.key` and, since 3.0, `secrets.key`). Remove any stale
   `state.db-wal` / `state.db-shm` that are not part of the backup.
3. Make sure the files belong to the service user and the key files have mode 0600.
4. Start the server **with the same version or a newer one**. A newer version migrates the database. An older version
   refuses a newer database.

After a restore:

- Agents enrolled **after** the backup are unknown to the restored database. They get `401 unknown_agent`, exit with
  code 3 and must be enrolled again.
- Agents revoked **after** the backup are active again in the database, but have usually been uninstalled. Revoke them
  again.
- Executions that ran after the backup are not in the history. Their results may still arrive from agent spools for
  jobs the restored database does not know. Those results are ignored.

## Testing a backup

Restore into a scratch directory and start a server on loopback:

```sh
opspilot-server serve --data-dir ./restore-test --bind 127.0.0.1:18080
curl -s http://127.0.0.1:18080/readyz
```

Signing in and seeing your servers confirms the backup is usable. Agents are not affected: they talk only to the URL
they were enrolled with.
