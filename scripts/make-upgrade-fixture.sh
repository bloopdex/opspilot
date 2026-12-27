#!/usr/bin/env bash
# Makes crates/opspilot-server/tests/fixtures/state-<version>.db with the real released binaries of <version>:
# a server with an enrolled agent, an execution, a check, a CLI token and audit records. The 4.0 upgrade test
# (api::tests_v4::released_databases_upgrade) opens these files. Needs gh, curl, unzip or tar, and a built
# opspilot-server of this repository (its `backup` copies the database without migrating it) and Node 22.5+ for
# scripts/scrub-fixture.mjs, which replaces this machine's details with neutral values.
#   scripts/make-upgrade-fixture.sh 1.0.0
set -euo pipefail
v="${1:?usage: scripts/make-upgrade-fixture.sh <released version, e.g. 3.0.0>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null; sleep 1; rm -rf "$work"' EXIT
case "$(uname -s)" in
  MINGW*|MSYS*) asset="opspilot-$v-x86_64-pc-windows-msvc.zip"; ext=.exe ;;
  Darwin) asset="opspilot-$v-aarch64-apple-darwin.tar.gz"; ext= ;;
  *) asset="opspilot-$v-x86_64-unknown-linux-gnu.tar.gz"; ext= ;;
esac
gh release download "v$v" --repo bloopdex/opspilot --pattern "$asset" --pattern SHA256SUMS --dir "$work"
(cd "$work" && grep " $asset\$" SHA256SUMS | sha256sum -c -)
case "$asset" in *.zip) unzip -q "$work/$asset" -d "$work/bin" ;; *) mkdir "$work/bin" && tar xzf "$work/$asset" -C "$work/bin" ;; esac
b="$(dirname "$(find "$work/bin" -name "opspilot-server$ext" | head -1)")"
port=$((20000 + RANDOM % 10000)); url="http://127.0.0.1:$port"; data="$work/data"
"$b/opspilot-server$ext" serve --bind "127.0.0.1:$port" --data-dir "$data" 2> "$work/server.log" &
for _ in $(seq 50); do grep -q "listening on" "$work/server.log" 2>/dev/null && break; sleep 0.2; done
token="$(grep -oE '[0-9a-f]{64}' "$work/server.log" | head -1)"
jar="$work/cookies"
csrf="$(curl -sf -c "$jar" -H 'content-type: application/json' "$url/api/v1/setup" \
  -d "{\"token\":\"$token\",\"username\":\"admin\",\"password\":\"fixture password 1\"}" | grep -oE '"csrf_token":"[^"]+"' | cut -d'"' -f4)"
api() { curl -sf -b "$jar" -H 'content-type: application/json' -H "x-csrf-token: $csrf" -X "$1" "$url/api/v1$2" ${3:+-d "$3"}; }
sid="$(api POST /servers '{"name":"web-1","labels":{"env":"prod"}}' | grep -oE '"id":[0-9]+' | head -1 | cut -d: -f2)"
enroll="$(api POST "/servers/$sid/enrollment" '{}' | grep -oE '"token":"[^"]+"' | cut -d'"' -f4)"
api POST /checks "{\"name\":\"self\",\"kind\":\"tcp\",\"target\":\"127.0.0.1:$port\",\"interval_secs\":30,\"timeout_secs\":5}" > /dev/null
printf '[execution]\nallow = ["observe"]\n' > "$work/agent.toml"
"$b/opspilot-agent$ext" enroll --url "$url" --token "$enroll" --policy "$work/agent.toml" --state-dir "$work/agent"
"$b/opspilot-agent$ext" run --policy "$work/agent.toml" --state-dir "$work/agent" 2> "$work/agent.log" &
export OPSPILOT_CONFIG="$work/cli.json"
echo "fixture password 1" | "$b/opspilot$ext" --url "$url" login --username admin --password-stdin
# Not `cli | grep -q`: under pipefail, grep exiting early can fail the pipeline (SIGPIPE).
for _ in $(seq 60); do grep -q online <<<"$("$b/opspilot$ext" servers list)" && break; sleep 0.5; done
"$b/opspilot$ext" exec web-1 system.info > /dev/null
out="$root/crates/opspilot-server/tests/fixtures/state-$v.db"
mkdir -p "$(dirname "$out")"; rm -f "$out"
"$root/target/debug/opspilot-server$ext" backup --data-dir "$data" --out "$work/backup"
cp "$work/backup/state.db" "$out"
node "$root/scripts/scrub-fixture.mjs" "$out"
echo "wrote $out"
