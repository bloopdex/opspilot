#!/bin/sh
# Installs the OpsPilot agent on a systemd Linux host, unprivileged and observe-only.
#   sudo sh install-agent.sh ./opspilot-agent [service ...]
# Services named on the command line are added to nothing automatically: the script prints the agent.toml entries,
# sudoers lines and systemd override that would allow controlling them, for you to review and apply.
set -eu

bin=${1:?usage: install-agent.sh path/to/opspilot-agent [service ...]}
shift
here=$(dirname "$0")
[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
[ -f "$bin" ] || { echo "no such file: $bin" >&2; exit 1; }

if ! id opspilot >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/opspilot --shell /usr/sbin/nologin opspilot
fi
# Read-only access to the journal, for journald log sources.
if getent group systemd-journal >/dev/null; then usermod -a -G systemd-journal opspilot; fi

install -m 0755 "$bin" /usr/local/bin/opspilot-agent
install -d -m 0750 -o root -g opspilot /etc/opspilot
if [ ! -f /etc/opspilot/agent.toml ]; then
  install -m 0640 -o root -g opspilot "$here/agent.toml.example" /etc/opspilot/agent.toml
fi
install -d -m 0700 -o opspilot -g opspilot /var/lib/opspilot
install -m 0644 "$here/systemd/opspilot-agent.service" /etc/systemd/system/opspilot-agent.service
systemctl daemon-reload
/usr/local/bin/opspilot-agent check-policy --policy /etc/opspilot/agent.toml

cat <<MSG

Installed. Next:
  1. In the OpsPilot dashboard: Servers > Add server > Enroll agent, then run the command it shows:
       sudo -u opspilot opspilot-agent enroll --url https://... --token ope_...
  2. sudo systemctl enable --now opspilot-agent
The agent starts observe-only. Edit /etc/opspilot/agent.toml to allow more (it reloads by itself).
MSG

if [ $# -gt 0 ]; then
  systemctl=$(command -v systemctl)
  echo
  echo "To let OpsPilot control these services, review and apply:"
  echo
  echo "# /etc/opspilot/agent.toml"
  echo "[services]"
  echo "sudo = true"
  printf 'allowed = ['; sep=""; for s in "$@"; do printf '%s"%s"' "$sep" "$s"; sep=", "; done; echo "]"
  echo
  echo "# visudo -f /etc/sudoers.d/opspilot"
  for s in "$@"; do
    echo "opspilot ALL=(root) NOPASSWD: $systemctl start $s, $systemctl stop $s, $systemctl restart $s"
  done
  echo
  echo "# systemctl edit opspilot-agent   (sudo needs new privileges)"
  echo "[Service]"
  echo "NoNewPrivileges=no"
fi
