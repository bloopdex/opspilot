# ADR-012: Users can be limited to server groups; limits are enforced in queries, with 404s

- Status: accepted (2026-12-27)

**Context.** Larger teams want an operator for the database servers who neither sees nor touches the web servers
(FR-5).

**Options.** Per-server ACLs (fine-grained, hard to review). Separate control planes per team (no shared view).
Limits by server group, the unit operators already use.

**Decision.** An admin can limit a non-admin user to a list of groups (`users.scoped` plus `user_groups`). The flag is
separate from the list, so removing every group leaves the user seeing nothing rather than everything; only an
explicit null lifts the limit. Admins are never limited. Every server-bound query takes the scope as a parameter
(`server_in_scope`): server lists and details, metrics, executions (list, detail, cancel, request), impact, alerts,
the overview and reports. Out-of-scope servers answer 404, the same as a missing one, so ids are not confirmed.
Procedure runs need every step's server in scope; a limited user sees and decides only approvals and runs they
requested. Checks, incidents, resources, procedures and alert rules stay fleet-wide records.

**Why.** Groups are already how fleets are organized. Filtering in SQL keeps lists, counts and pages consistent.

**Consequences.** A limited user can still read fleet-wide records (a check's target, an incident's title). Group
membership of a server is managed by admins only, so a limited user cannot move a server into their scope.

**Revisit when** teams need per-procedure or per-check ownership.
