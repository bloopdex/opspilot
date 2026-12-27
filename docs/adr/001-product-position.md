# ADR-001: Product position — safe execution first, monitoring enough to act

- Status: accepted (2026-12-27)

**Problem.** "Infrastructure operations control center" can absorb every feature of Nagios, Grafana, Rundeck and
Ansible. A solo developer cannot build all of that well.

**Decision.** OpsPilot's core is *safe, explainable, dependency-aware execution*: typed actions, two-key
authorization (control plane + agent policy), execution records, procedures, and impact warnings. Monitoring is
limited to what an operator needs to decide to act: host metrics with history, service state, HTTP/TCP checks,
threshold alerts.

**Alternatives.** Monitoring-first (competes with Netdata/Prometheus, no differentiation); automation-first over SSH
(Rundeck/Ansible territory, inherits "SSH key can do anything").

**Consequences.** No TSDB, no log search, no configuration management. Users who need deep telemetry keep their
Prometheus; OpsPilot links to it rather than replacing it.

**Revisit when** users consistently need a metric OpsPilot cannot sample, or monitoring becomes the reason people adopt it.
