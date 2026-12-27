# ADR-013: Agent keys rotate on an admin's request, proved by the old key and confirmed by the new one

- Status: accepted (2026-12-27)

**Context.** Agent keys never changed after enrollment. A key that may have leaked could only be replaced by
revoking and re-enrolling the agent (FR-14).

**Options.** Re-enrollment with a new token (needs someone on the host). The control plane generates the new key
(it would then know the private key). The agent generates a new key when asked and registers its public half.

**Decision.** An admin asks for a rotation (`POST /servers/{id}/rotate-key`); the next heartbeat response carries
`rotate_key: true` (an additive field: protocol stays 1). The agent writes the new key to `agent.key.new`, then sends
`POST /agent/v1/rotate` with the new public key, signed with the current key (timestamp and nonce as every request).
The control plane accepts a new key only while a rotation is requested, replaces the stored key, clears the request
and audits it. The agent then renames the file to `agent.key`. Sending the stored key again is accepted as a
confirmation, so an agent restarted mid-rotation finishes with the key the control plane has. If the answer is lost,
the agent keeps `agent.key.new` and switches to it when its current key is refused (`bad_signature`); it deletes it
only when the control plane says the new key's signature is wrong (`bad_signature`), never on another refusal such
as a clock-skew 401 at boot (the 3.0 security review, finding 3).

**Why.** The private key never leaves the host. A rotation cannot be forced by someone with only the API: it needs
the agent's current key and an admin's request. No lost answer can strand the agent without a key the control plane
accepts.

**Consequences.** A thief with the old key could answer a pending rotation request first; the real agent then loses
access and must be re-enrolled, which is visible (offline agent, audit entry). Rotate only when the host is trusted;
revoke and re-enroll otherwise.

**Revisit when** keys should rotate on a schedule.
