# Contributing

Thank you for helping. This page covers how to build, test and propose a change. [ARCHITECTURE.md](ARCHITECTURE.md)
and [docs/development.md](docs/development.md) explain the code.

## Build and test

You need Rust (stable; the minimum is `rust-version` in `Cargo.toml`), Node 24 or newer for the dashboard, and `git`
on `PATH` (the end-to-end tests use it as a harmless command). Nothing is mocked: tests start real servers, agents
and CLI processes in temporary directories.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build --workspace          # the real-process tests run the built binaries
cargo test --workspace
cargo deny check                 # licenses, advisories, sources
```

The dashboard, from `web/`:

```sh
npm ci
npm run lint && npm run typecheck && npm test && npm run build
npx playwright test              # needs `cargo build --workspace` and `npm run build` first
```

## Proposing a change

1. **Branch** from `main`: `feat/…`, `fix/…`, `docs/…` or `chore/…`.
2. **Commits** follow [Conventional Commits](https://www.conventionalcommits.org/): `feat(scope): …`, `fix(scope): …`,
   `docs: …`, `test: …`, `chore: …`, `ci: …`. A breaking change says `BREAKING CHANGE:` in the body.
3. **Tests.** New behaviour comes with a test. A bug fix comes with a test that failed before the fix. Do not skip,
   weaken or delete a failing test to get a green build.
4. **Security.** A change that touches authentication, authorization, the agent protocol, the agent policy or command
   execution updates [docs/threat-model.md](docs/threat-model.md) if a threat or control changes. Never add a shell,
   a way to run an arbitrary command, or an execution path that skips the agent's policy.
5. **Decisions.** A change to architecture, the protocol, storage or dependencies adds an ADR in `docs/adr/`.
6. **Changelog.** Add a line under "Unreleased" in `CHANGELOG.md`.

## Code style

- `unsafe` is forbidden in every crate.
- Errors tell the user what to do next.
- Comments explain *why*, not *what*.
- The dashboard is keyboard-accessible and passes axe (WCAG 2.1 AA) in both themes. The Playwright test enforces this.
