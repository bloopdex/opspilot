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

## Backing up (4.0)

The service user writes the backup, so give it a directory of its own first (once):

```sh
sudo install -d -o opspilot-server -g opspilot-server -m 0700 /var/backups/opspilot
sudo -u opspilot-server opspilot-server backup --data-dir /var/lib/opspilot-server --out /var/backups/opspilot/$(date +%F)
```

The service user is `opspilot-server` since 4.1 (`opspilot` before: use that name on an installation that still runs
the 4.0 unit).

It runs while the server runs: the database is copied with SQLite's `VACUUM INTO`, a consistent snapshot that
includes what is still in the WAL. The output directory must not exist or be empty; on Unix it is made 0700 and every
file in it 0600 (the command fails if it cannot, for example on a directory that belongs to someone else). It holds
`state.db`, `signing.key`, `secrets.key` and `manifest.json`: the SHA-256 of each file, the schema version and the
audit log's last record and head. Keep the backups where only administrators can read them: `state.db` holds password
and token hashes, and the keys are secrets. On Windows (4.1) the backup directory gets an owner-only ACL (SYSTEM,
Administrators and the account that ran the command) that its files inherit; the command fails if it cannot set it.

A broken audit chain does not stop a backup (a copy is most needed then): the command warns, and the manifest records
where the chain breaks.

**Container:**

```sh
docker compose exec opspilot opspilot-server backup --data-dir /data --out /data/backup-$(date +%F)
docker compose cp opspilot:/data/backup-$(date +%F) ./
```

Before 4.0, stop the server and copy the data directory, or use `sqlite3 state.db ".backup …"` and copy the key files
next to it (never `cp` a running database: the WAL would be missing).

## Restoring (4.0)

```sh
sudo systemctl stop opspilot-server
sudo -u opspilot-server opspilot-server restore --data-dir /var/lib/opspilot-server --from /var/backups/opspilot/2026-12-27
sudo systemctl start opspilot-server
```

`restore` copies the backup into a staging directory inside the data directory and checks the copies before it
changes anything: each file against the manifest, `PRAGMA integrity_check`, the schema version (a backup from a newer
server is refused), the absence of triggers and views (OpsPilot never creates them), and the audit chain (a broken one
is refused unless `--accept-broken-audit`, for example to investigate it). Only then does it move the current files to
`pre-restore-<time>` and the checked ones in; if that fails, it puts the current files back. It refuses while a server
holds the data directory (`server.lock`). Remove `pre-restore-<time>` once the restored server works. A backup from an
older version is migrated when it is restored, as at an upgrade.

The manifest is not signed: a restore trusts the backup as much as the place it was kept.

**Container** (the server must be stopped, so run the command in a one-off container on the same volume):

```sh
docker compose stop opspilot
docker compose run --rm -v "$PWD/backup-2026-12-27":/backup:ro opspilot restore --data-dir /data --from /backup
docker compose start opspilot
```

A backup made by hand (before 4.0) has no manifest: stop the server, put `state.db`, `signing.key` and `secrets.key`
in the data directory, remove stale `state.db-wal` / `state.db-shm`, and start the same or a newer version.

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
