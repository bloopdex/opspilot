# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately: on GitHub, open **Security → Report a vulnerability** for this repository
(private vulnerability reporting). Do not open a public issue for a vulnerability.

Include the version (`opspilot-server --version`, `opspilot-agent --version`), the steps to reproduce and what you
expected. Never include real tokens, keys or host names: use a reproduction with test data.

You get an acknowledgement within 7 days. A fix is released as a patch version, and the advisory is published when
the fix is available.

## Supported versions

| Version | Supported |
|---|---|
| 4.x (latest minor) | yes |
| 1.x–3.x | no: upgrade ([docs/upgrading.md](docs/upgrading.md)); databases of every release upgrade automatically |

## Scope

In scope:

- `opspilot-server`, its HTTP API and the agent protocol;
- `opspilot-agent`, including its local policy enforcement;
- the `opspilot` CLI;
- the dashboard;
- the container image, the packaging files (including `install-server.sh` and `install-agent.sh`) and the release
  archives.

Of particular interest:

- any way to run something on a host that its `agent.toml` does not allow;
- shell or argument injection;
- bypassing the role policy, typed confirmation or the emergency stop;
- forging, replaying or redirecting jobs or agent requests;
- a viewer changing state.

[docs/security.md](docs/security.md) describes the security model. [docs/threat-model.md](docs/threat-model.md)
holds the threat analysis and the known residual risks.
