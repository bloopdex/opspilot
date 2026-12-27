# ADR-005: Per-agent Ed25519 keys, signed requests, signed jobs

- Status: accepted (2026-12-27)

**Problem.** Agent impersonation, replay and a TLS-terminating proxy that could alter traffic.

**Options.** Shared secret per agent (stored on the control plane in usable form); mTLS client certificates (needs a
CA, breaks behind TLS-terminating proxies); per-agent asymmetric keys with application-level signatures.

**Decision.**
- *Enrollment:* an admin creates a server; the control plane returns a one-time enrollment token (256 bits, stored
  as a BLAKE3 hash, valid 15 minutes, single use). The agent generates an Ed25519 key pair locally, sends its public
  key with the token, and receives its agent id and the control plane's public signing key, which it pins.
- *Agent → control plane:* every request carries `x-opspilot-agent`, `x-opspilot-time` (Unix seconds),
  `x-opspilot-nonce` (128 bits) and `x-opspilot-signature` over
  `opspilot-agent-v1\n{METHOD}\n{PATH}\n{time}\n{nonce}\n{sha256(body)}`. The control plane rejects clock skew
  beyond 300 s and any nonce seen in that window.
- *Control plane → agent:* each job is signed by the control plane key over its canonical JSON (id, agent id,
  action, params, issued, expires). The agent verifies the signature, the addressee and the expiry, and records the
  job id so a job runs at most once.
- Library: `ring` (already in the TLS stack). `ed25519-dalek` is avoided (RUSTSEC-2026-0620 in its curve dependency,
  as recorded by Weftcheck).

**Consequences.** Works through any proxy; a leaked database does not let an attacker act as an agent (only public
keys are stored). The control plane signing key is a file in the data directory (threat model: residual risk).

**Revisit when** hardware-backed keys (TPM) are wanted on hosts, or key rotation needs to be automatic (3.0 added
administrator-triggered rotation, ADR-013).
