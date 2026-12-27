# ADR-011: Notifications go through a queue, with channel URLs sealed at rest

- Status: accepted (2026-12-27)

**Context.** 3.0 sends alerts to Slack, Discord, ntfy and generic webhooks. Their URLs are secrets: whoever has a
Slack or Discord webhook URL can post to that channel. Endpoints fail and time out. A slow endpoint must not delay
alert evaluation.

**Options.** Send from the alert loop (simple; one slow endpoint stalls alerting). A queue table drained by its own
loop. For the secrets: store in plain text with the database (anyone with a backup posts to the channels); encrypt
with a key derived from an admin password (the server cannot send unattended); encrypt with a random key file next to
the database, kept out of database backups.

**Decision.** Alert transitions (firing, resolved, including "resolved because the rule changed") insert one
`notifications` row per routed channel at or above the channel's minimum severity, in the same transaction as the
alert. A separate loop every 5 s delivers up to 20 due rows through the guarded HTTP client (the one checks use:
10 s timeout, no redirects, cloud-metadata addresses refused), retries with 30 s, 1, 2 and 4 min backoff, and marks
the row `failed` after 5 attempts. Delivered and failed rows are kept 30 days. Channel URLs are sealed with
ChaCha20-Poly1305 under a random 32-byte `secrets.key` in the data directory (owner-only permissions), with a fresh
random nonce per seal. API responses, the audit log and the dashboard show only `scheme://host/…`. Channels are
admin-only. Discord messages disable mentions; ntfy titles and tags are single-line.

**Why.** Alerting never waits on the network. A database copy alone does not reveal the URLs. Nothing is sent that
was not decided in a committed transaction.

**Consequences.** Backups must include `secrets.key` to keep working channels after a restore (otherwise the URLs
cannot be unsealed and deliveries fail with a clear error; re-enter them). Delivery is at least once: a crash after
sending and before recording can send a message twice. An administrator can still point a channel at an internal
address, as with checks.

**Revisit when** an external secret store is required, or email/SMS channels are added.
