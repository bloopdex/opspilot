#!/usr/bin/env bash
# The Linux installation path, tested under real systemd on a DISPOSABLE host (CI: .github/workflows/ci.yml, job
# linux-install). It installs a released control plane and agent the way that release documented, then follows this
# repository's docs: upgrade with packaging/install-server.sh and install-agent.sh, restarts, backup, rollback, key
# rotation, revocation, replacing a server's agent, uninstalling, and a fresh installation. The control plane sits
# behind Caddy with a private CA, as in docs/installation.md. It creates users, units and files under /etc, /usr/local
# and /var: never run it on a machine you care about.
#   OPSPILOT_DISPOSABLE_HOST=1 scripts/test-linux-install.sh <old-version> <new-archive-dir>
# <new-archive-dir> is laid out like an extracted release archive: binaries, web/ and packaging/.
set -euo pipefail

[ "${OPSPILOT_DISPOSABLE_HOST:-}" = 1 ] || { echo "refusing: set OPSPILOT_DISPOSABLE_HOST=1 on a disposable host" >&2; exit 2; }
old_version=${1:?usage: test-linux-install.sh <old-version> <new-archive-dir>}
new=$(cd "${2:?usage: test-linux-install.sh <old-version> <new-archive-dir>}" && pwd)
work=$(mktemp -d)
on_exit() {
  local rc=$?
  [ "$rc" -eq 0 ] || sudo journalctl -u caddy -u opspilot-server -u opspilot-agent --no-pager -n 80 || true
  jobs -p | xargs -r kill 2>/dev/null || true
  rm -rf "$work"
  exit "$rc"
}
trap on_exit EXIT
host=ops.example.test
url=https://$host
export OPSPILOT_CONFIG=$work/cli.json

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; exit 1; }
wait_for() { # wait_for <description> <command...>: up to 60 s
  local what=$1; shift
  for _ in $(seq 120); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done
  fail "timed out waiting for: $what"
}
cli() { "$new/opspilot" "$@"; }
api() { # api <METHOD> <path> [json]: the API with the CLI's stored token; on an error, prints its body
  local token out; token=$(jq -r .token "$OPSPILOT_CONFIG")
  if ! out=$(curl -sS --fail-with-body --cacert "$work/ca.pem" -H "authorization: Bearer $token" \
    -H 'content-type: application/json' -X "$1" "$url/api/v1$2" ${3:+-d "$3"}); then
    echo "api $1 $2: $out" >&2
    return 22
  fi
  printf '%s\n' "$out"
}
agent_status() { api GET "/servers/$sid" | jq -r .agent.status; }
agent_online() { [ "$(agent_status)" = online ]; }
agent_field() { cli --json servers show "$1" | jq -r ".agent.$2"; }
agent_version_is() { [ "$(agent_field host-1 version)" = "$1" ]; }
key_rotated() { [ "$(agent_field host-1 key_rotated_at)" != null ]; }
check_up() { [ "$(cli --json checks list | jq -r '.items[0].status')" = up ]; }
ready() { curl -sf --cacert "$work/ca.pem" "$url/readyz"; }
token_since() { sudo journalctl -u opspilot-server --no-pager --since "$1" | grep -oE '[0-9a-f]{64}' | tail -1; }
has_token_since() { [ -n "$(token_since "$1")" ]; }
agent_stopped() { ! systemctl is-active --quiet opspilot-agent; }
unit_prop() { systemctl show -p "$2" --value "$1"; }
mode_owner() { sudo stat -c '%a %U' "$1"; }
expect() { # expect <description> <actual> <expected>
  [ "$2" = "$3" ] || fail "$1: got '$2', expected '$3'"
  echo "ok: $1 = $3"
}

step "Prerequisites: Caddy with its internal CA in front of 127.0.0.1:8080"
command -v caddy >/dev/null || { sudo apt-get update -qq && sudo apt-get install -y -qq caddy >/dev/null; }
echo "127.0.0.1 $host" | sudo tee -a /etc/hosts >/dev/null
printf '%s {\n\ttls internal\n\treverse_proxy 127.0.0.1:8080\n}\n' "$host" | sudo tee /etc/caddy/Caddyfile >/dev/null
sudo systemctl restart caddy
root_crt=/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt
wait_for "Caddy's internal CA" sudo test -s "$root_crt"
sudo install -m 0644 -o "$(id -u)" "$root_crt" "$work/ca.pem"

step "Download and verify the released $old_version archive"
old_asset=opspilot-$old_version-x86_64-unknown-linux-gnu.tar.gz
base=https://github.com/bloopdex/opspilot/releases/download/v$old_version
curl -sfL -o "$work/$old_asset" "$base/$old_asset"
curl -sfL -o "$work/SHA256SUMS" "$base/SHA256SUMS"
(cd "$work" && grep " $old_asset\$" SHA256SUMS | sha256sum -c -)
tar xzf "$work/$old_asset" -C "$work"
old=$work/opspilot-$old_version-x86_64-unknown-linux-gnu

step "install-agent.sh refuses unsafe input before changing anything"
if sh "$new/packaging/install-agent.sh" "$new/opspilot-agent" 2>"$work/err"; then fail "ran without root"; fi
grep -q "run as root" "$work/err"
if sudo sh "$new/packaging/install-agent.sh" "$new/opspilot-agent" 'nginx.service, /bin/sh' 2>"$work/err"; then
  fail "accepted a service name that would become a sudoers command"
fi
grep -q "not a service unit name" "$work/err"
if sudo sh "$new/packaging/install-agent.sh" /etc/hostname 2>"$work/err"; then fail "accepted a non-binary"; fi
if sudo sh "$new/packaging/install-server.sh" 2>"$work/err"; then fail "first server install without --public-url"; fi
grep -q "first installation" "$work/err"
if sudo sh "$new/packaging/install-server.sh" --public-url 'https://x.example"; rm -rf /' 2>"$work/err"; then
  fail "accepted a public URL with shell characters"
fi
if [ -e /usr/local/bin/opspilot-agent ] || [ -e /usr/local/bin/opspilot-server ] || id opspilot-server 2>/dev/null; then
  fail "a refused run changed the host"
fi
echo "ok: refused runs left the host unchanged"

step "Install the $old_version control plane as its docs said (user opspilot, shared with the agent)"
sudo useradd --system --home-dir /var/lib/opspilot-server --shell /usr/sbin/nologin opspilot
sudo install -m 0755 "$old/opspilot-server" "$old/opspilot" /usr/local/bin/
sudo mkdir -p /usr/share/opspilot && sudo cp -r "$old/web" /usr/share/opspilot/web
sudo install -d -m 0750 /etc/opspilot
printf 'OPSPILOT_BIND=127.0.0.1:8080\nOPSPILOT_BEHIND_PROXY=true\nOPSPILOT_PUBLIC_URL=%s\n' "$url" \
  | sudo tee /etc/opspilot/server.env >/dev/null
sudo install -m 0644 "$old/packaging/systemd/opspilot-server.service" /etc/systemd/system/
since=$(date '+%F %T')
sudo systemctl daemon-reload && sudo systemctl enable --now opspilot-server
wait_for "the setup token in the journal" has_token_since "$since"
setup=$(token_since "$since")
wait_for "the control plane through Caddy" ready
expect "listening address" "$(ss -ltnH 'sport = :8080' | awk '{print $4}' | sort -u)" "127.0.0.1:8080"
curl -sf --cacert "$work/ca.pem" -H 'content-type: application/json' "$url/api/v1/setup" \
  -d "{\"token\":\"$setup\",\"username\":\"admin\",\"password\":\"disposable host 1\"}" >/dev/null
echo "disposable host 1" | cli --url "$url" --ca-file "$work/ca.pem" login --username admin --password-stdin
expect "server version" "$(api GET /system/info | jq -r .version)" "$old_version"

step "Install the $old_version agent with its installer, enroll it, start it"
sudo sh "$old/packaging/install-agent.sh" "$old/opspilot-agent" >/dev/null
sudo install -m 0644 "$work/ca.pem" /etc/opspilot/ca.pem
cli servers add host-1 >/dev/null
sid=$(cli --json servers show host-1 | jq -r .id)
etoken=$(cli --json servers enroll host-1 | jq -r .token)
sudo -u opspilot /usr/local/bin/opspilot-agent enroll --url "$url" --token "$etoken" --ca-file /etc/opspilot/ca.pem
sudo systemctl enable --now opspilot-agent
wait_for "the agent online" agent_online
cli exec host-1 system.info >/dev/null
# 4.0.0 defaults the timeout to 10 s, so its shortest interval with that default is 15 s (4.1 accepts 10).
cli checks add control-plane --tcp 127.0.0.1:8080 --interval 15 >/dev/null
wait_for "the check up" check_up
expect "agent data directory" "$(mode_owner /var/lib/opspilot)" "700 opspilot"

step "Restarts: the agent and the control plane reconnect, nothing is lost"
sudo systemctl restart opspilot-agent
wait_for "the agent online after its restart" agent_online
sudo systemctl restart opspilot-server
wait_for "the control plane after its restart" ready
wait_for "the agent online after a control-plane restart" agent_online
cli exec host-1 system.info >/dev/null
runs_before=$(api GET "/executions?server_id=$sid" | jq '.items | length')
[ "$runs_before" -ge 2 ] || fail "execution history: $runs_before"
echo "ok: $runs_before executions kept across restarts"

step "Upgrade the control plane with install-server.sh (new user opspilot-server)"
env_sum=$(sudo sha256sum /etc/opspilot/server.env)
sudo sh "$new/packaging/install-server.sh" | tee "$work/upgrade.txt"
grep -q "still uses the previous version" "$work/upgrade.txt"
expect "server.env kept" "$(sudo sha256sum /etc/opspilot/server.env)" "$env_sum"
# The commands the installer printed: the data directory still belongs to 4.0.0's user until the restart.
grep -q "sudo -u opspilot opspilot-server backup" "$work/upgrade.txt"
grep -q "sudo chown -R opspilot-server: /var/backups/opspilot" "$work/upgrade.txt"
sudo install -d -o opspilot -g opspilot -m 0700 /var/backups/opspilot
sudo -u opspilot opspilot-server backup --data-dir /var/lib/opspilot-server --out /var/backups/opspilot/pre-upgrade
sudo systemctl restart opspilot-server
sudo chown -R opspilot-server: /var/backups/opspilot
wait_for "the upgraded control plane" ready
new_version=$("$new/opspilot-server" --version | awk '{print $2}')
expect "server version" "$(api GET /system/info | jq -r .version)" "$new_version"
expect "service user" "$(unit_prop opspilot-server User)" "opspilot-server"
expect "data directory (chowned by systemd)" "$(mode_owner /var/lib/opspilot-server)" "700 opspilot-server"
expect "signing key" "$(mode_owner /var/lib/opspilot-server/signing.key)" "600 opspilot-server"
if sudo -u opspilot test -r /var/lib/opspilot-server/signing.key; then fail "the agent user can read the server's key"; fi
echo "ok: the agent user cannot read the control plane's data"
wait_for "the agent online after the upgrade" agent_online
expect "execution history after the upgrade" "$(api GET "/executions?server_id=$sid" | jq '.items | length')" "$runs_before"
expect "audit chain" "$(cli --json audit-verify | jq -r .intact)" "true"

step "Upgrade the agent with install-agent.sh"
sudo cp /etc/opspilot/agent.toml "$work/agent.toml.before"
sudo sh "$new/packaging/install-agent.sh" "$new/opspilot-agent" | tee "$work/agent-upgrade.txt"
grep -q "Restart to use it" "$work/agent-upgrade.txt"
sudo cmp /etc/opspilot/agent.toml "$work/agent.toml.before" || fail "install-agent.sh changed agent.toml"
sudo systemctl restart opspilot-agent
wait_for "the upgraded agent" agent_version_is "$new_version"
cli exec host-1 system.info >/dev/null

step "Rollback: the $old_version binaries and the pre-upgrade backup"
sudo systemctl stop opspilot-server
sudo install -m 0755 "$old/opspilot-server" "$old/opspilot" /usr/local/bin/
sudo rm -rf /usr/share/opspilot/web && sudo cp -r "$old/web" /usr/share/opspilot/web
sudo -u opspilot-server opspilot-server restore --data-dir /var/lib/opspilot-server --from /var/backups/opspilot/pre-upgrade
sudo systemctl start opspilot-server
wait_for "the rolled-back control plane" ready
expect "server version after rollback" "$(api GET /system/info | jq -r .version)" "$old_version"
wait_for "the agent online after the rollback" agent_online
sudo sh "$new/packaging/install-server.sh" >/dev/null
sudo systemctl restart opspilot-server
wait_for "the re-upgraded control plane" ready
expect "server version" "$(api GET /system/info | jq -r .version)" "$new_version"
wait_for "the agent online again" agent_online

step "A damaged backup is refused and changes nothing"
sudo cp -a /var/backups/opspilot/pre-upgrade /var/backups/opspilot/damaged
sudo sh -c 'printf x >> /var/backups/opspilot/damaged/state.db'
sudo systemctl stop opspilot-server
if sudo -u opspilot-server opspilot-server restore --data-dir /var/lib/opspilot-server --from /var/backups/opspilot/damaged; then
  fail "restored a damaged backup"
fi
# This test starts the server six times within seconds, past systemd's default start limit (5 in 10 s).
sudo systemctl reset-failed opspilot-server
sudo systemctl start opspilot-server
wait_for "the control plane after the refused restore" ready
wait_for "the agent online after the refused restore" agent_online

step "Key rotation under systemd"
cli servers rotate-key host-1 >/dev/null
wait_for "the rotated key" key_rotated
cli exec host-1 system.info >/dev/null

step "Revocation: the agent stops and systemd does not restart it"
restarts=$(unit_prop opspilot-agent NRestarts)
cli servers revoke host-1 --confirm host-1 >/dev/null
wait_for "the agent to exit" agent_stopped
sleep 8 # longer than RestartSec
expect "agent exit status" "$(unit_prop opspilot-agent ExecMainStatus)" "3"
expect "agent restarts" "$(unit_prop opspilot-agent NRestarts)" "$restarts"
expect "agent active state" "$(unit_prop opspilot-agent ActiveState)" "failed"

step "Replacing the server's agent: a new identity, enrolled into the same server record"
sudo systemctl disable --now opspilot-agent 2>/dev/null || true
sudo systemctl reset-failed opspilot-agent
sudo find /var/lib/opspilot -mindepth 1 -delete
etoken=$(cli --json servers enroll host-1 | jq -r .token)
sudo -u opspilot /usr/local/bin/opspilot-agent enroll --url "$url" --token "$etoken" --ca-file /etc/opspilot/ca.pem
sudo systemctl enable --now opspilot-agent
wait_for "the replacement agent online" agent_online
expect "servers" "$(cli --json servers list | jq '.items | length')" "1"
cli exec host-1 system.info >/dev/null
[ "$(api GET "/executions?server_id=$sid" | jq '.items | length')" -gt "$runs_before" ] || fail "history lost"
echo "ok: same server record, history kept"

step "Uninstall as docs/installation.md says"
sudo systemctl disable --now opspilot-agent
sudo rm -rf /etc/systemd/system/opspilot-agent.service /usr/local/bin/opspilot-agent /var/lib/opspilot /etc/opspilot/agent.toml
sudo userdel opspilot
sudo systemctl disable --now opspilot-server
sudo rm -rf /etc/systemd/system/opspilot-server.service /usr/local/bin/opspilot-server /usr/local/bin/opspilot
sudo rm -rf /usr/share/opspilot /etc/opspilot/server.env /etc/systemd/system/opspilot-server.service.bak
sudo systemctl daemon-reload
sudo test -d /var/lib/opspilot-server || fail "uninstalling removed the control plane's data"
# This test's CA copy; then /etc/opspilot must be empty: rmdir fails otherwise.
sudo rm -f /etc/opspilot/ca.pem
sudo rmdir /etc/opspilot
sudo rm -rf /var/lib/opspilot-server /var/backups/opspilot
sudo userdel opspilot-server
for p in /usr/local/bin/opspilot-agent /usr/local/bin/opspilot-server /etc/opspilot /var/lib/opspilot \
  /etc/systemd/system/opspilot-server.service /etc/systemd/system/opspilot-server.service.bak \
  /etc/systemd/system/opspilot-agent.service /usr/share/opspilot; do
  [ ! -e "$p" ] || fail "left behind: $p"
done
if id opspilot 2>/dev/null || id opspilot-server 2>/dev/null; then fail "users left behind"; fi
echo "ok: nothing left"

step "Fresh installation with this version's installers"
sudo sh "$new/packaging/install-server.sh" --public-url "$url" | tee "$work/fresh.txt"
grep -q "enable --now opspilot-server" "$work/fresh.txt"
expect "server.env" "$(mode_owner /etc/opspilot/server.env)" "640 root"
since=$(date '+%F %T')
sudo systemctl enable --now opspilot-server
wait_for "the setup token" has_token_since "$since"
setup=$(token_since "$since")
wait_for "the fresh control plane" ready
curl -sf --cacert "$work/ca.pem" -H 'content-type: application/json' "$url/api/v1/setup" \
  -d "{\"token\":\"$setup\",\"username\":\"admin\",\"password\":\"disposable host 2\"}" >/dev/null
rm -f "$OPSPILOT_CONFIG"
echo "disposable host 2" | cli --url "$url" --ca-file "$work/ca.pem" login --username admin --password-stdin
sudo sh "$new/packaging/install-agent.sh" "$new/opspilot-agent" nginx.service | tee "$work/fresh-agent.txt"
grep -q 'allowed = \["nginx.service"\]' "$work/fresh-agent.txt"
sudo install -m 0644 "$work/ca.pem" /etc/opspilot/ca.pem
cli servers add host-2 >/dev/null
sid=$(cli --json servers show host-2 | jq -r .id)
etoken=$(cli --json servers enroll host-2 | jq -r .token)
sudo -u opspilot /usr/local/bin/opspilot-agent enroll --url "$url" --token "$etoken" --ca-file /etc/opspilot/ca.pem
sudo systemctl enable --now opspilot-agent
wait_for "the fresh agent online" agent_online
cli exec host-2 system.info >/dev/null
expect "server user" "$(unit_prop opspilot-server User)" "opspilot-server"
expect "agent user" "$(unit_prop opspilot-agent User)" "opspilot"

step "Scenario B: a service fails; check, alert, incident, notification, automated restart, recovery"
# The service OpsPilot looks after: a plain unit that does not restart itself.
printf '[Service]\nExecStart=/usr/bin/python3 -m http.server 8099 --bind 127.0.0.1\nRestart=no\n' |
  sudo tee /etc/systemd/system/demo-web.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl start demo-web
# Service control as docs/configuration.md#services describes, with what install-agent.sh printed for this unit.
sudo sh "$new/packaging/install-agent.sh" "$new/opspilot-agent" demo-web.service | tee "$work/demo-agent.txt" >/dev/null
grep -qx 'opspilot ALL=(root) NOPASSWD: /usr/bin/systemctl start demo-web.service, /usr/bin/systemctl stop demo-web.service, /usr/bin/systemctl restart demo-web.service' "$work/demo-agent.txt"
printf '[execution]\nallow = ["observe", "operate", "disruptive"]\n\n[services]\nsudo = true\nallowed = ["demo-web.service"]\n' |
  sudo tee /etc/opspilot/agent.toml >/dev/null
grep -x 'opspilot ALL=.*demo-web.service' "$work/demo-agent.txt" | sudo tee /etc/sudoers.d/opspilot >/dev/null
sudo chmod 0440 /etc/sudoers.d/opspilot
sudo visudo -cf /etc/sudoers.d/opspilot >/dev/null
sudo mkdir -p /etc/systemd/system/opspilot-agent.service.d
printf '[Service]\nNoNewPrivileges=no\n' | sudo tee /etc/systemd/system/opspilot-agent.service.d/override.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart opspilot-agent
wait_for "the agent online with service control" agent_online
# A webhook receiver standing in for the team's chat: it appends each notification to a file.
cat >"$work/receiver.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        with open(sys.argv[1], "ab") as f:
            f.write(body + b"\n")
        self.send_response(204)
        self.end_headers()
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", 8098), H).serve_forever()
PY
python3 "$work/receiver.py" "$work/hooks.txt" &
cli checks add demo-web --tcp 127.0.0.1:8099 --interval 10 >/dev/null
demo_up() { [ "$(cli --json checks list | jq -r '.items[] | select(.name == "demo-web") | .status')" = up ]; }
wait_for "the demo-web check up" demo_up
check=$(cli --json checks list | jq -r '.items[] | select(.name == "demo-web") | .id')
channel=$(api POST /channels '{"name":"ops-hook","kind":"webhook","url":"http://127.0.0.1:8098/hook"}' | jq -r .id)
proc=$(api POST /procedures '{"name":"restart-demo-web","steps":[
  {"name":"restart","server":"host-2","action":"service.restart","params":{"unit":"demo-web.service"}},
  {"name":"wait","wait_for_check":"demo-web","timeout_secs":60}]}' | jq -r .id)
rule=$(api POST /alert-rules "{\"name\":\"demo-web-down\",\"kind\":\"check\",\"check_id\":$check,\"severity\":\"major\",\"open_incident\":true,\"channels\":[$channel]}" | jq -r .id)
api POST /automations "{\"name\":\"heal-demo-web\",\"procedure_id\":$proc,\"trigger\":\"alert\",\"alert_rule_id\":$rule,\"allowed_classes\":[\"observe\",\"operate\",\"disruptive\"],\"enabled\":true,\"confirm\":\"heal-demo-web\"}" >/dev/null
alert_status() { api GET "/alerts?rule_id=$rule" | jq -r '.items[0].status'; }
alert_is() { [ "$(alert_status)" = "$1" ]; }
hook_has() { grep -q "\"event\":\"$1\"" "$work/hooks.txt"; }
run_succeeded() { [ "$(api GET "/runs?procedure_id=$proc" | jq -r '.items[0].status')" = succeeded ]; }
# The failure: the process dies and, with Restart=no, stays down.
sudo systemctl kill -s KILL demo-web
wait_for "the alert firing" alert_is firing
incident=$(api GET "/alerts?rule_id=$rule" | jq -r '.items[0].incident_id')
[ "$incident" != null ] || fail "the alert opened no incident"
wait_for "the firing notification" hook_has firing
wait_for "the automation's restart run to succeed" run_succeeded
expect "demo-web after the automated restart" "$(systemctl is-active demo-web)" "active"
wait_for "the alert resolved" alert_is resolved
wait_for "the resolution notification" hook_has resolved
timeline=$(api GET "/incidents/$incident")
expect "incident has the automated run" "$(jq '.runs | length' <<<"$timeline")" "1"
echo "$timeline" | jq -r '.timeline[] | "  timeline: \(.kind) \(.message // "")"'

echo
echo "LINUX-INSTALL-OK"
