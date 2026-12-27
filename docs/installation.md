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

```sh
sudo useradd --system --home-dir /var/lib/opspilot-server --shell /usr/sbin/nologin opspilot
sudo install -m 0755 opspilot-server opspilot /usr/local/bin/
sudo mkdir -p /usr/share/opspilot && sudo cp -r web /usr/share/opspilot/web
sudo install -d -m 0750 /etc/opspilot
sudo tee /etc/opspilot/server.env >/dev/null <<'EOF'
OPSPILOT_BIND=127.0.0.1:8080
OPSPILOT_BEHIND_PROXY=true
OPSPILOT_PUBLIC_URL=https://ops.example.org
EOF
sudo install -m 0644 packaging/systemd/opspilot-server.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now opspilot-server
sudo journalctl -u opspilot-server | grep -A2 "setup token"
```

Put an HTTPS reverse proxy (Caddy, nginx) in front, or set `OPSPILOT_TLS_CERT`/`OPSPILOT_TLS_KEY` and bind to a
public address. See [configuration.md](configuration.md#remote-access).

The unit runs as `opspilot` with a strict sandbox (`ProtectSystem=strict`, no capabilities). State is in
`/var/lib/opspilot-server`.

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

If the control plane uses a private CA, add `--ca-file /path/ca.pem` to `enroll`. The agent then trusts only that CA.

### Windows

Run an elevated PowerShell:

```powershell
New-Item -ItemType Directory -Force "$env:ProgramData\OpsPilot" | Out-Null
Copy-Item packaging\agent.toml.example "$env:ProgramData\OpsPilot\agent.toml"
.\opspilot-agent.exe enroll --url https://ops.example.org --token ope_…
.\opspilot-agent.exe run
```

To run it as a service, use your service wrapper of choice under a dedicated low-privilege account, and restrict the
ACLs on `%ProgramData%\OpsPilot\agent` to that account. A native Windows service installer is not part of 1.0.

## Uninstalling an agent

Revoke it in the dashboard first (the key stops working at once). Then:

```sh
sudo systemctl disable --now opspilot-agent
sudo rm -rf /etc/systemd/system/opspilot-agent.service /usr/local/bin/opspilot-agent /var/lib/opspilot /etc/opspilot/agent.toml
sudo userdel opspilot
```
