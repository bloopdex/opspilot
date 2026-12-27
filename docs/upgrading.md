# Upgrading

## Versioning

OpsPilot uses semantic versioning for the whole product (control plane, agent, CLI and dashboard share one
version). Three interfaces carry their own version:

| Interface | Version in 1.0 | Rule |
|---|---|---|
| HTTP API | `/api/v1` | Additive changes only within a major version |
| Agent protocol | `1` (accepted range 1–1) | The control plane accepts a range. Agents report their protocol at every heartbeat. |
| Database schema | `PRAGMA user_version` (1 in 1.0) | Migrated forward automatically at start; never downgraded |

## Procedure (control plane)

1. Read the release notes in [CHANGELOG.md](../CHANGELOG.md) for every version you are skipping.
2. **Back up** the data directory ([backup-and-restore.md](backup-and-restore.md)).
3. Stop the server, replace the binary and the `web/` directory (or pull the new image), and start it.
4. The server applies pending migrations in one transaction each, then starts. If a migration fails, the database is
   left at the previous version and the server exits with the error.
5. Check **Settings → Control plane** for the version and schema.

**Downgrading** is not supported. An older server refuses a database migrated by a newer one ("state database
version N is newer than this server"). To go back, restore the backup taken in step 2.

## Agents

Upgrade the control plane first, then agents, one host at a time:

```sh
sudo install -m 0755 opspilot-agent /usr/local/bin/opspilot-agent
sudo systemctl restart opspilot-agent
```

The identity, ledger and spool carry over, so no re-enrollment is needed. Results waiting in the spool are delivered
after the restart.

Each release states which agent protocol versions it accepts. Within a major version, a new control plane accepts the
previous agents.

## Version notes

### 1.0.0

First release. Nothing to migrate.
