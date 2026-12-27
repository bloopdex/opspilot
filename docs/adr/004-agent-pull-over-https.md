# ADR-004: Agents connect out over HTTPS and long-poll for jobs

- Status: accepted (2026-12-27)

**Problem.** How do the control plane and agents talk?

**Options.**
1. *SSH push* (Ansible, Rundeck): needs inbound SSH and a key on the control plane that can log in everywhere.
2. *Inbound agent port* (NRPE, Checkmk pull): every host opens a port; the control plane must reach every host.
3. *gRPC bidirectional streams*: efficient; adds HTTP/2 + protobuf toolchain; proxies are harder.
4. *Message broker* (Salt/ZeroMQ, MQTT): one more service to run and secure.
5. *Agent-initiated HTTPS with long-poll.*

**Decision.** Option 5. The agent sends a heartbeat (with a metrics sample) every 15 s and holds one long-poll
request (`POST /agent/v1/jobs/poll`, up to 25 s) for work. Results are posted back. Everything is JSON over
HTTP/1.1, behind any reverse proxy.

**Why.** No inbound ports on managed hosts; works through NAT and corporate proxies; one protocol for everything;
dispatch latency is the time to answer a held request (milliseconds), not a poll interval.

**Trade-offs.** One held connection per agent (fine at the target scale); a job is delivered at most as fast as the
agent reconnects after a network failure (backoff capped at 30 s).

**Revisit when** concurrent agents exceed a few thousand, or streaming output is needed (then WebSocket).
