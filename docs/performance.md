# Performance baselines

Measured for 4.0 with the real release binaries and `crates/opspilot-e2e/tests/load.rs`. These are baselines on one
machine, not guarantees: run the same command on your hardware.

```sh
cargo build --release --workspace
cargo test --release -p opspilot-e2e --test load -- --ignored --nocapture --test-threads 1
```

`LOAD_SECS` (default 180) and `FOOTPRINT_SECS` (default 120) change how long each part measures. Both tests fail
when their requirement is not met.

## Machine and run

| | |
|---|---|
| Date | 2026-12-27 |
| Machine | Windows 11 (build 26200), Intel Core i5-14400F (16 logical CPUs), 16 GiB RAM |
| Build | release profile, the 4.0 working tree on top of `bf84422` (v3.0.0) |
| Other load | none (an earlier run made while the same machine compiled had multi-second spikes and is not used) |

## NFR-3: agent footprint

The real `opspilot-agent`, enrolled with an observe-only policy, idle (no jobs) at its 15 s heartbeat, sampled once a
second for 120 s after a 20 s warm-up.

| Measure | Result | Requirement |
|---|---|---|
| Resident memory (working set) | mean 15.7 MiB, max 15.8 MiB (16.6 MB) | < 20 MB |
| CPU | 0.03 % of one core | < 1 % |

Not measured: Linux (the agent's main platform). On Linux the figure is RSS rather than the Windows working set;
expect it to be of the same order, and measure before relying on it.

## NFR-4: control plane with 200 agents

The real `opspilot-server`, behind a simulated proxy so each agent has its own client address as on a real network.
200 simulated agents with real Ed25519 keys and signed requests send a heartbeat every 15 s (metrics, two disks,
capabilities, a service) and keep a long-poll open for jobs. An operator reads the overview, servers, executions and
audit pages every 250 ms (rotating) and asks for `system.info` on a different agent every 3 s; the agent answers with a
result. 180 s.

| Request | Count | p50 ms | p95 ms | p99 ms | max ms |
|---|---|---|---|---|---|
| Operator GET (overview, servers, executions, audit) | 705 | 1.7 | **12.8** | 32.1 | 83.6 |
| Operator POST /executions | 58 | 1.8 | 6.8 | 41.3 | 41.3 |
| Agent heartbeat | 2395 | 3.3 | 12.9 | 59.2 | 245.5 |
| Job delivery (operator request → job in the agent's hands) | 58 | 3.0 | 8.1 | 121.5 | 121.5 |
| Agent result | 58 | 1.6 | 11.8 | 41.0 | 41.0 |

Server process: resident memory mean 28.6 MiB, max 38.7 MiB; CPU 3.0 % of one core. 58 jobs queued, 58 results
accepted, 0 errors. Requirement: p95 API latency < 100 ms. **Met** (12.8 ms).

Setting up the 200 servers, enrollment tokens and enrollments took 2.6 s.

## Audit verification, backup and restore (4.1)

`audit_backup_restore_durations`: the real server; 20,000 audited changes (group updates from 8 writers), then each
operation once. Command timings include starting the `opspilot-server` process. `AUDIT_RECORDS` changes the size.
Same machine as above, 4.1 working tree, 2026-12-27.

| Operation | ms |
|---|---|
| `GET /audit/verify` (server running) | 50 |
| `opspilot-server verify-audit` (offline) | 41 |
| `backup` (server running) | 82 |
| `restore` into an empty directory (checks sums, integrity, schema and the chain first) | 80 |
| `verify-audit` of the restored copy | 41 |

20,002 audit records, database 2.6 MiB. Verification reads the log in pages, so its time grows with the number of
records; at these sizes it is well under a second.

## Linux and macOS (hosted runners)

The `bench` workflow (`.github/workflows/bench.yml`, run by hand) runs the same three tests on GitHub's
ubuntu-24.04 and macos-15 runners. These are shared virtual machines: compare a run only with runs on the same runner
image, not with the Windows figures above.

## What these numbers do not cover

- A database grown over months: the run starts empty. Metric retention (48 h raw, 30 days rolled up) bounds the
  largest tables; the audit log is not trimmed.
- More than one operator, procedures with many steps, alert rules firing, or notification delivery during the load.
- TLS: the server ran behind a simulated proxy (plain HTTP on loopback); TLS adds the handshake cost per connection.
