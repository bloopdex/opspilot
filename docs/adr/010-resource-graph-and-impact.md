# ADR-010: A small resource graph explains impact; it does not decide

- Status: accepted (2026-12-27)

**Context.** Before a service restart, operators need to know what may break: the application on that server, and
whatever depends on it. Incidents need affected resources.

**Options.** Discover dependencies automatically (network flows, eBPF): invasive and often wrong. Import from a CMDB:
another system. Let operators declare resources and edges, with the source recorded.

**Decision.** Resources (application, database, cache, worker, external, service) optionally run on a server and
are implemented by a unit. Dependency edges are acyclic (checked on insert) and record their source (`configured`
today; `observed` and `inferred` are reserved). Impact of an action on a server = the resources on that server (all of
them, or only the one whose unit matches a service action) plus everything that depends on them, transitively, each
with the reason. Impact is shown before confirmation, stored in the decision text, and used to fill an incident's
affected resources. It never allows or refuses anything.

**Why.** Explainable and cheap. A wrong edge makes a warning wrong, not an action unsafe.

**Consequences.** The graph is only as good as what operators enter. Since 3.0 a resource also shows its health (from its server's agent, its unit and firing alerts) and is at least degraded when something it depends on is down or degraded; alerts whose servers affect the resources of an unresolved incident join that incident. Health is shown, never used to allow or refuse.

**Revisit when** agents can observe connections reliably (then add `observed` edges with their evidence).
