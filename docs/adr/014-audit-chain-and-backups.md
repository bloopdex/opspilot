# ADR-014: The audit log is a hash chain; backups are checked copies taken online

- Status: accepted (2026-12-27)

**Context.** Audit rows could only be appended through the API, but anyone able to write `state.db` could change or
remove them unnoticed (T11, FR-61). Backups needed `sqlite3` or a stop, and nothing checked a backup before it
replaced the live state.

**Options.** For the audit: a keyed MAC (the key would sit next to the database, so whoever can edit the file can
also re-key it), an external log service (a new dependency), or a keyless hash chain anchored outside the database.
For backups: file copies after a stop, `VACUUM INTO` online, or SQLite's backup API.

**Decision.** Each audit record stores `hash = SHA-256(previous hash, id, at, actor, action, target, outcome, ip,
detail)`, written in the same transaction as the record (a savepoint inside a caller's transaction, `BEGIN IMMEDIATE`
otherwise). Migration 4 chains the records written before 4.0. `opspilot-server verify-audit`, `GET /audit/verify`
and `opspilot audit-verify` recompute the chain and name the first record that does not match. Each prints an anchor,
`<last id>:<head>`; the server prints one at every start (so the service log keeps an outside record) and every
backup's manifest holds one. Given an anchor noted earlier (`--anchor`, `?anchor=`), verification also checks that
this record is still there with that hash.

`opspilot-server backup` writes `state.db` (`VACUUM INTO`, consistent while the server runs), `signing.key`,
`secrets.key` and `manifest.json` (SHA-256 of each file, schema version, audit head) into an empty directory.
`restore` copies the backup into a staging directory and checks the copies (sums, `PRAGMA integrity_check`, schema
version, no triggers or views, the audit chain) before it changes anything; it refuses while a server holds the data
directory's lock (`server.lock`, which `serve` holds for its lifetime); it then moves what it replaces into
`pre-restore-<time>` (never deleted) and the checked files in, and moves everything back if that fails. A broken
audit chain does not stop a backup; it is recorded in the manifest, and restoring such a backup needs
`--accept-broken-audit`.

**Why.** A chain needs no key to protect and no new service, and it makes a changed, inserted or removed record
visible. Anchoring the head outside the database is what makes a rewrite of the whole chain, or a removal at its end,
visible too. Checks before a restore turn a damaged or edited backup into a refusal instead of a broken control
plane.

**Consequences.** Someone who can write the database can recompute the chain from the record they change; only a
comparison with a head noted earlier (service log, backup manifest, a ticket) shows that. Every audit write reads the
previous hash first (one indexed row). Verification reads every record; at a million records it takes seconds, on its
own read-only connection.

**Revisit when** the audit log should be shipped to an external store as it is written, or signed by a key the
control plane does not hold.
