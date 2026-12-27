# ADR-008: Host metrics sampled by the agent, stored downsampled in SQLite

- Status: accepted (2026-12-27)

**Options.** Run Prometheus node_exporter and scrape it (a second agent, a TSDB); OpenTelemetry collector (heavy);
sample in the agent.

**Decision.** The agent samples CPU, memory, swap, per-mount disk usage, network byte counters, load average and
uptime with the `sysinfo` crate every heartbeat (15 s) and sends the sample in the heartbeat. The control plane
stores raw samples 48 h and 5-minute averages (max for CPU) 30 days. Threshold evaluation uses the raw samples.

**Why.** One agent, one protocol; enough resolution to decide to act. `sysinfo` works on Linux, macOS and Windows,
so the agent's real collection path also runs on the development machine.

**Revisit when** users need custom metrics or higher resolution (then accept a Prometheus remote-read link instead).
