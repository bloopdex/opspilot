# Development

## Layout

```
crates/opspilot-core     shared rules: action catalog, agent policy, protocol types, signatures
crates/opspilot-server   control plane (API, engine, SQLite store, dashboard host)
crates/opspilot-agent    host agent
crates/opspilot-cli      `opspilot` command
crates/opspilot-e2e      real-process end-to-end tests
web/                     dashboard (React, Vite, Tailwind); web/e2e: Playwright
packaging/               systemd units, agent installer, example agent policy
docs/                    user and design documentation; docs/adr: decisions
```

[ARCHITECTURE.md](../ARCHITECTURE.md) explains how the parts fit together.

## Running locally

```sh
cargo build --workspace
(cd web && npm ci && npm run build)
./target/debug/opspilot-server serve --data-dir ./opspilot-data --web-dir web/dist
```

For dashboard work, run `npm run dev` in `web/`. Vite proxies `/api` to `OPSPILOT_API` (default
`http://127.0.0.1:8080`).

A local agent:

```sh
cp packaging/agent.toml.example ./agent.toml       # then allow what you want to try
./target/debug/opspilot-agent enroll --url http://127.0.0.1:8080 --token ope_… --policy ./agent.toml --state-dir ./agent-data
./target/debug/opspilot-agent run --policy ./agent.toml --state-dir ./agent-data
```

`opspilot-data/` and `agent-data/` are git-ignored.

## Tests

| Command | Runs |
|---|---|
| `cargo test -p opspilot-core` | Catalog validation, policy parsing and authorization, signatures |
| `cargo test -p opspilot-server` | Store (migrations, audit chain), backup and restore, engine, checks against real sockets, the in-process API suites (1.0–4.0) with a simulated signed agent, upgrades of databases written by the released 1.0.0, 2.0.0 and 3.0.0 binaries (`tests/fixtures`, made by `scripts/make-upgrade-fixture.sh`), and `docs/openapi.json` against the routes and request types |
| `cargo test -p opspilot-agent` | argv runner (no shell, timeouts, output caps), job verification, ledger, metrics |
| `cargo build --workspace && cargo test -p opspilot-e2e` | Real server, agent and CLI processes, including backup, restore and audit verification |
| `cargo build --release --workspace && cargo test --release -p opspilot-e2e --test load -- --ignored --nocapture --test-threads 1` | Performance baselines (NFR-3, NFR-4), by hand; results in [performance.md](performance.md) |
| `cd web && npm test` | Dashboard unit tests (Vitest, jsdom) |
| `cd web && npx playwright test` | Browser end-to-end with axe, against a real server and agent (needs both builds) |

After changing a route or a request type, regenerate the API description with `node scripts/gen-openapi.mjs` (from
the repository root; it reads the version from `Cargo.toml`); the server test fails while the two disagree.

In tests, the server's long-poll hold is 1 s instead of 25 s (`POLL_HOLD_SECS`), so the API suite runs in seconds.

## Adding an action

1. Add it to `CATALOG` in `crates/opspilot-core/src/actions.rs`: name, class, typed parameters, timeout, summary.
2. If it needs host configuration, extend `AgentPolicy::authorize` and `capabilities()` in `policy.rs`.
3. Implement it in `crates/opspilot-agent/src/exec.rs` with `run_argv` (never a shell).
4. Extend `advertised()` in `api/executions.rs` if the control plane can pre-check it.
5. Add tests for validation, authorization and execution, and document it in [operations.md](operations.md) and
   [security.md](security.md).

## Adding a migration

Append a string to `MIGRATIONS` in `crates/opspilot-server/src/store.rs`. Never edit a released migration. Each one
runs in a transaction and bumps `PRAGMA user_version`. Note it in [upgrading.md](upgrading.md).

## Releasing

1. Set the version in `Cargo.toml` (`[workspace.package]`) and `web/package.json`, and run `cargo build` to update
   `Cargo.lock`.
2. Move "Unreleased" in `CHANGELOG.md` to `## X.Y.Z — date`.
3. Commit, tag `vX.Y.Z` and push the tag. `.github/workflows/release.yml` checks that the tag, versions and changelog
   agree, runs all CI gates, builds archives for Linux, Windows and macOS with `SHA256SUMS`, publishes the GitHub
   release and pushes the container image to GHCR.

A manual run of the release workflow (with a version) builds everything as a release candidate without publishing.
