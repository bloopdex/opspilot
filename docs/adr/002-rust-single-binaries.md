# ADR-002: Rust for control plane, agent and CLI

- Status: accepted (2026-12-27)

**Problem.** Three programs: a long-running control plane, an agent that runs on every managed host (low overhead,
no runtime to install), and a CLI.

**Options.** Go (great for agents, not the owner's BloopLab stack); TypeScript/Node (agent would need a Node runtime
on every host); JVM (heavy agent); Rust.

**Decision.** Rust 2024 workspace: `opspilot-core` (the one formal model: protocol, action catalog, policy,
signatures), `opspilot-server`, `opspilot-agent`, `opspilot` (CLI). `unsafe_code = "forbid"`.

**Why.** Static binaries with no runtime; small agent footprint; the owner's other tools (Vaultline, Weftcheck) are
Rust, and Weftcheck's server (axum, SQLite, sessions, sealed secrets) is reused rather than rewritten.

**Trade-offs.** Slower compile; fewer contributors than Go. **Revisit when** cross-compiling the agent to a target
becomes impractical.
