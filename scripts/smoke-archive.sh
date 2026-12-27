#!/usr/bin/env bash
# Runs a release archive's own binaries against each other on this machine (Linux, macOS or Windows Git Bash):
# the server with the packaged dashboard, an observe-only agent enrolled with a one-time token, the CLI, a backup,
# a restore into a new directory and the audit check. Everything stays on loopback in a temporary directory.
# The release workflow runs it on every archive before publishing.
#   scripts/smoke-archive.sh <extracted-archive-dir>
set -euo pipefail

dir=$(cd "${1:?usage: smoke-archive.sh <extracted-archive-dir>}" && pwd)
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ext=.exe ;; *) ext= ;; esac
srv=$dir/opspilot-server$ext agent=$dir/opspilot-agent$ext cli=$dir/opspilot$ext
for b in "$srv" "$agent" "$cli"; do [ -x "$b" ] || { echo "missing or not executable: $b" >&2; exit 1; }; done
[ -f "$dir/web/index.html" ] || { echo "missing: $dir/web/index.html" >&2; exit 1; }
for f in install-agent.sh install-server.sh agent.toml.example systemd/opspilot-agent.service systemd/opspilot-server.service; do
  [ -f "$dir/packaging/$f" ] || { echo "missing: packaging/$f" >&2; exit 1; }
done

work=$(mktemp -d)
pids=()
on_exit() {
  local rc=$?
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then tail -n 40 "$work"/*.log 2>/dev/null || true; fi
  sleep 1
  rm -rf "$work"
  exit "$rc"
}
trap on_exit EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }
wait_for() {
  local what=$1; shift
  for _ in $(seq 120); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done
  fail "timed out waiting for: $what"
}

port=$((20000 + RANDOM % 20000)); url=http://127.0.0.1:$port
export OPSPILOT_CONFIG=$work/cli.json
version=$("$srv" --version | awk '{print $2}')
for b in "$agent" "$cli"; do
  [ "$("$b" --version | awk '{print $2}')" = "$version" ] || fail "$b is not version $version"
done

"$srv" serve --bind "127.0.0.1:$port" --data-dir "$work/data" --web-dir "$dir/web" 2>"$work/server.log" &
pids+=($!)
wait_for "the server" curl -sf "$url/readyz"
token=$(grep -oE '[0-9a-f]{64}' "$work/server.log" | head -1)
grep -q '<div id="root">' <<<"$(curl -sf "$url/")" || fail "the dashboard is not served"
curl -sf -H 'content-type: application/json' "$url/api/v1/setup" \
  -d "{\"token\":\"$token\",\"username\":\"admin\",\"password\":\"archive smoke 1\"}" >/dev/null
echo "archive smoke 1" | "$cli" --url "$url" login --username admin --password-stdin
"$cli" servers add smoke-1 >/dev/null
etoken=$("$cli" --json servers enroll smoke-1 | grep -oE '"token": *"[^"]+"' | cut -d'"' -f4)
printf '[execution]\nallow = ["observe"]\n' >"$work/agent.toml"
"$agent" check-policy --policy "$work/agent.toml"
"$agent" enroll --url "$url" --token "$etoken" --policy "$work/agent.toml" --state-dir "$work/agent"
"$agent" run --policy "$work/agent.toml" --state-dir "$work/agent" 2>"$work/agent.log" &
pids+=($!)
online() { grep -q online <<<"$("$cli" servers list)"; }
wait_for "the agent online" online
"$cli" exec smoke-1 system.info >"$work/exec.out" || fail "system.info: $(cat "$work/exec.out")"
"$cli" audit-verify
"$srv" backup --data-dir "$work/data" --out "$work/backup"
"$srv" restore --data-dir "$work/restored" --from "$work/backup"
"$srv" verify-audit --data-dir "$work/restored"
echo "ARCHIVE-SMOKE-OK $version $(uname -s) $(uname -m)"
