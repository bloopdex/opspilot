# Upgrading

## Versioning

OpsPilot uses semantic versioning for the whole product (control plane, agent, CLI and dashboard share one
version). Three interfaces carry their own version:

| Interface | Version in 2.0 | Rule |
|---|---|---|
| HTTP API | `/api/v1` | Additive changes only within a major version |
| Agent protocol | `1` (accepted range 1–1) | The control plane accepts a range. Agents report their protocol at every heartbeat. |
| Database schema | `PRAGMA user_version` (2; 1 in 1.0) | Migrated forward automatically at start; never downgraded |

## Procedure (control plane)

1. Read the release notes in [CHANGELOG.md](../CHANGELOG.md) for every version you are skipping.
2. **Back up** the data directory ([backup-and-restore.md](backup-and-restore.md)).
3. Replace the binaries and the `web/` directory, then restart. With systemd (4.1), from the extracted archive:
   `sudo sh packaging/install-server.sh`, then `sudo systemctl restart opspilot-server`; the installer keeps
   `server.env` and the data and prints the backup command for step 2. With the container: pull the new image and
   recreate the container.
4. The server applies pending migrations in one transaction each, then starts. If a migration fails, the database is
   left at the previous version and the server exits with the error.
5. Check **Settings → Control plane** for the version and schema.

**Downgrading** is not supported. An older server refuses a database migrated by a newer one ("state database
version N is newer than this server"). To go back (a rollback): stop the server, install the older binaries and
`web/`, restore the backup taken in step 2 with the older `opspilot-server restore`, and start it. Going back from
4.1.0 to 4.0.0 this way is tested by `scripts/test-linux-install.sh` in CI.

## Agents

Upgrade the control plane first, then agents, one host at a time:

```sh
sudo sh packaging/install-agent.sh ./opspilot-agent     # 4.1; before: sudo install -m 0755 opspilot-agent /usr/local/bin/
sudo systemctl restart opspilot-agent
```

The identity, ledger and spool carry over, so no re-enrollment is needed. Results waiting in the spool are delivered
after the restart.

Each release states which agent protocol versions it accepts. Within a major version, a new control plane accepts the
previous agents.

## Version notes

### 4.1.0

- **No schema change** (still 4): 4.1.0 and 4.0.0 open each other's databases, so going back needs no restore.
- **The control plane's service user is `opspilot-server`** (it was `opspilot`, the agent's user too, so an agent on the
  same host could read the job-signing key). `packaging/install-server.sh` creates the user and installs the new unit;
  at the next start systemd hands `/var/lib/opspilot-server` to it (`StateDirectory=`). Re-own what you added for the
  old user: TLS key files, and backup directories (`sudo chown -R opspilot-server: /var/backups/opspilot`). The
  pre-upgrade backup runs as `opspilot`, because the data directory is still its own until the restart; the installer
  prints the exact commands. Run `backup` and `restore` as `opspilot-server` from then on. Keep the `opspilot` user if an agent runs on the host;
  remove it otherwise.
- **A password change or reset also ends the user's API tokens.** Sign in to the CLI again (`opspilot login`) after
  changing your password.
- **Checks, check-driven automations:** changing or deleting a check that an automation's alert rule watches now
  needs the admin role (operators get 403).
- **Group-limited users** see only their servers' events in incident timelines, and create, change or remove only
  resources on their servers.
- **The CLI** refuses `http://` URLs other than this machine's, and has `--ca-file` for a private CA.
- **Checks and notifications ignore `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`**: through a proxy the address guard
  could not see where a check connects. Notification channels behind a mandatory proxy no longer reach it.
- **State directories are made owner-only at start** (agent, control plane, backups): mode 0700 on Unix, an owner-only
  ACL on Windows. Where that is not possible (not the owner), a warning is printed and nothing else changes.
- **API v1** gains `anchor_status` and `verified_at` in `GET /audit/verify`; each verification is recorded in the
  audit log as `audit_verify`. Agent protocol 1 is unchanged.

### 4.0.0

- **Schema 3 → 4, automatic.** The audit table gains a `hash` column; the upgrade chains the existing records in
  order (seconds even for large logs). Back up first: a 4.0 database cannot be opened by 3.0. Upgrades from databases
  written by the released 1.0.0, 2.0.0 and 3.0.0 binaries are tested.
- **`opspilot-server backup` and `restore`** replace the manual procedure ([backup-and-restore.md](backup-and-restore.md)).
- **One server per data directory:** `serve` now holds `server.lock` in the data directory and refuses to start if
  another server holds it.
- **API v1 and agent protocol 1 are unchanged** except for `GET /audit/verify`. Agents of every earlier version keep
  working.
- `docs/openapi.json` describes the API.

### 3.0.0

- **Schema 2 → 3, automatic.** New tables for notification channels, deliveries, maintenance windows and user
  groups; new columns on users (`scoped`), checks (`cert_warn_days`, `cert_expires_at`), servers (key rotation) and
  automations (`daily_at`, `cooldown_minutes`, `cooldown_until`). Existing data is kept: users stay unlimited, checks
  keep working without a certificate warning, automations keep their intervals. Back up first: a 3.0 database cannot be
  opened by 2.0.
- **A new secret file, `secrets.key`**, is created in the data directory at the first 3.0 start. It encrypts
  notification channel URLs. Back it up with the database and the signing key; without it, restored channels cannot
  send (re-enter their URLs).
- **API v1 and agent protocol 1 are unchanged** except for additions. 2.0 and 1.0 agents keep working; they cannot
  rotate their keys until upgraded (a rotation request to an old agent simply stays pending; cancel it by revoking or
  leave it). Upgrade agents to use key rotation.
- **One behaviour change for API clients:** `PUT /alert-rules/{id}` replaces the rule's `channels` with the list sent
  (empty when left out). Clients that edit rules should send `channels` back.
- Nothing new is sent or blocked after the upgrade: there are no channels, maintenance windows or group limits until
  someone creates them.

### 2.0.0

- **Schema 1 → 2, automatic.** New tables for procedures, runs, approvals, automations, alert rules, alerts,
  incidents, resources and dependencies; executions gain `run_id` and `incident_id`. Existing data is kept. Back up
  first: a 2.0 database cannot be opened by 1.0.
- **API v1 and agent protocol 1 are unchanged** except for additions. 1.0 agents work with a 2.0 control plane;
  upgrading agents is optional (they are the same code).
- **One behaviour change for API clients:** if an admin turns on approvals for a class, `POST /executions` returns
  202 with `{"approval": …}` instead of 201. Nothing changes until approvals are turned on (all off after the
  upgrade). `opspilot exec` exits 1 when a request is held.
- Nothing automatic runs after the upgrade: there are no automations until an admin creates and enables one.

### 1.0.0

First release. Nothing to migrate.
