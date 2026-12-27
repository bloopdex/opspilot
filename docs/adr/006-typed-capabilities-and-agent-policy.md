# ADR-006: Typed action catalog, enforced twice; never a shell

- Status: accepted (2026-12-27)

**Problem.** Remote execution must be useful (restart a service, read logs, run a known maintenance command) without
being a remote shell.

**Decision.**
1. *Catalog.* Actions are defined in `opspilot-core::actions`: a name, a class (`observe`, `operate`,
   `disruptive`), a parameter schema (typed, with limits) and a timeout. v1 catalog: `system.info`,
   `metrics.snapshot`, `process.list`, `service.status`, `service.start`, `service.stop`, `service.restart`,
   `logs.tail`, `command.run`, `check.http`, `check.tcp`.
2. *Agent policy* (`agent.toml`, root-owned): `execution.enabled`, allowed action classes, the service units that
   may be controlled, named log sources (name → file path or journald unit), named commands (argv array,
   per-parameter regex, timeout). The agent advertises the resulting capability set; the dashboard offers only those.
3. *Twice enforced.* The control plane validates params and applies role + policy (class → minimum role; disruptive
   may require approval). The agent re-validates params against the same schema and its own policy before executing.
4. *No shell.* Processes are spawned from argv arrays (`std::process::Command`), stdin closed, environment cleared
   except PATH/LANG, output capped at 64 KiB per stream, killed at the timeout.
5. *Privilege.* The agent runs as `opspilot`. Service control uses `sudo -n systemctl <verb> <unit>` only when the
   policy sets `service_manager.sudo = true`; the installer prints the exact sudoers lines for the allowed units.

**Alternatives.** Allow-listed command patterns (Zabbix `AllowKey`) — still strings, still shell-shaped; full shell
with audit (Rundeck) — audit is not prevention.

**Consequences.** New capabilities need code in the catalog. `command.run` covers the long tail without a shell.

**Revisit when** a common operation cannot be expressed as a catalog action or a named command.
