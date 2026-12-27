# Installation

OpsPilot has two parts:

- **Control plane** (`opspilot-server` with the dashboard, plus the `opspilot` CLI): one per installation.
- **Agent** (`opspilot-agent`): one per managed server. Agents connect out to the control plane, so managed servers
  need no open ports.

Release archives (`opspilot-<version>-<target>.tar.gz` / `.zip`, with `SHA256SUMS`) contain all three binaries, the
built dashboard (`web/`) and `packaging/`. Linux x86_64, Windows x86_64 and macOS arm64 are built. Agents on Linux use
systemd for service control. Windows agents use the Service Control Manager. On macOS, agents observe only.

Verify an archive before use:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

## Control plane

### Option A: container (Docker Compose, with automatic HTTPS)

```sh
git clone https://github.com/bloopdex/opspilot && cd opspilot
OPSPILOT_DOMAIN=ops.example.org docker compose up -d
docker compose logs opspilot   # shows the one-time setup token
```

Caddy obtains the certificate for `OPSPILOT_DOMAIN`. State lives in the `opspilot-data` volume. The image runs as a
non-root user with no shell. It is published as `ghcr.io/bloopdex/opspilot:<version>`.

### Option B: binary with systemd

From the extracted archive (4.1):

```sh
sudo sh packaging/install-server.sh --public-url https://ops.example.org
sudo systemctl enable --now opspilot-server
sudo journalctl -u opspilot-server | grep -A2 "setup token"
```

The installer:

- creates the system user `opspilot-server` (no login shell);
- installs `/usr/local/bin/opspilot-server`, `/usr/local/bin/opspilot` and the dashboard in `/usr/share/opspilot/web`,
  each by renaming a complete copy into place;
- writes `/etc/opspilot/server.env` (mode 0640, root) if it does not exist: listen on `127.0.0.1:8080` behind an HTTPS
  proxy for the public URL;
- installs `opspilot-server.service` (an existing, different unit is kept as `opspilot-server.service.bak`).

It refuses to run without root or systemd, outside an extracted archive, on a first installation without
`--public-url`, or with a public URL that is not `https://host[:port]`; a refused run changes nothing. It never
overwrites `server.env` or anything in `/var/lib/opspilot-server`, and never starts or restarts the service.

Put an HTTPS reverse proxy (Caddy, nginx) in front of `127.0.0.1:8080`. A minimal Caddyfile:

```
ops.example.org {
	reverse_proxy 127.0.0.1:8080
}
```

Or set `OPSPILOT_TLS_CERT`/`OPSPILOT_TLS_KEY` in `server.env` and bind to a public address (the key file must be
readable by `opspilot-server`). See [configuration.md](configuration.md#remote-access).

The unit runs as `opspilot-server` with a strict sandbox (`ProtectSystem=strict`, no capabilities). State is in
`/var/lib/opspilot-server` (0700). The control plane and the agents run as different users on purpose: an agent on the
control plane's own host must not be able to read the job-signing key that every agent trusts.

This path, with Caddy and a private CA in front, is tested on every change under real systemd on Ubuntu 24.04:
`scripts/test-linux-install.sh` installs the previous release as its documentation said, then upgrades, restarts,
backs up, rolls back, rotates and revokes an agent key, replaces an agent, uninstalls and installs afresh. Other
systemd distributions should behave the same, but are not tested.

### First start

Open the public URL. The setup page asks for the token from the server's output and creates the first administrator
(password: at least 12 characters). The token works once.

## Agents

### Linux (systemd)

From the extracted archive, on the managed server:

```sh
sudo sh packaging/install-agent.sh ./opspilot-agent
```

The installer:

- creates the system user `opspilot` (no login shell) and adds it to `systemd-journal`;
- installs `/usr/local/bin/opspilot-agent`;
- writes `/etc/opspilot/agent.toml` from the example if it does not exist (root-owned, readable by the agent; observe
  only);
- creates `/var/lib/opspilot` (mode 0700, owned by the agent);
- installs `opspilot-agent.service`, then checks the policy.

It does not enroll the agent or grant any service control. Then:

1. In the dashboard, open **Servers → Add server**, then **Enroll agent**. Run the command it shows (valid 15 minutes,
   single use):
   ```sh
   sudo -u opspilot opspilot-agent enroll --url https://ops.example.org --token ope_…
   ```
2. `sudo systemctl enable --now opspilot-agent`
3. The server shows **Online** within 15 seconds.

To allow service control, pass the services to the installer (`… ./opspilot-agent nginx.service`). It prints the
`agent.toml` entries, sudoers lines and systemd override for you to review and apply
([configuration.md](configuration.md#services)).

If the control plane uses a private CA, add `--ca-file /path/ca.pem` to `enroll`, with a file the `opspilot` user can
read (for example `/etc/opspilot/ca.pem`). The agent then trusts only that CA. The CLI takes the same `--ca-file`.

Running the installer again upgrades the binary and the unit; `agent.toml` and the agent's identity are kept. It
refuses service names that are not plain unit names, because they become sudoers lines.

### Windows

Run an elevated PowerShell:

```powershell
New-Item -ItemType Directory -Force "$env:ProgramData\OpsPilot" | Out-Null
Copy-Item packaging\agent.toml.example "$env:ProgramData\OpsPilot\agent.toml"
.\opspilot-agent.exe enroll --url https://ops.example.org --token ope_…
.\opspilot-agent.exe run
```

To run it as a service, use your service wrapper of choice under a dedicated low-privilege account. A native Windows
service installer is not part of OpsPilot.

Since 4.1 the agent gives its state directory (`%ProgramData%\OpsPilot\agent`, which would otherwise inherit read access
for every local user) an ACL of its own: full control for SYSTEM, Administrators and the account that runs it, nothing
for anyone else. If that account cannot change the ACL (it does not own the directory), the agent warns at start; then
set it yourself. The control plane does the same for its data directory.

## Uninstalling an agent

Revoke it in the dashboard first (the key stops working at once). Then:

```sh
sudo systemctl disable --now opspilot-agent
sudo rm -rf /etc/systemd/system/opspilot-agent.service /usr/local/bin/opspilot-agent /var/lib/opspilot /etc/opspilot/agent.toml
sudo userdel opspilot
```

Also remove `/etc/sudoers.d/opspilot` and the `systemctl edit` override if you added them.

## Uninstalling the control plane

Back up first if the data may be needed again. Then:

```sh
sudo systemctl disable --now opspilot-server
sudo rm -rf /etc/systemd/system/opspilot-server.service /usr/local/bin/opspilot-server /usr/local/bin/opspilot
sudo rm -rf /usr/share/opspilot /etc/opspilot/server.env /etc/systemd/system/opspilot-server.service.bak
sudo systemctl daemon-reload
```

This keeps the data in `/var/lib/opspilot-server`. Deleting it too removes users, servers, history and the signing
key, so every agent would have to be enrolled again with a new control plane:

```sh
sudo rm -rf /var/lib/opspilot-server /var/backups/opspilot
sudo userdel opspilot-server
```
