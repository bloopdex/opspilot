#!/bin/sh
# Installs or upgrades the OpsPilot control plane on a systemd Linux host, from an extracted release archive.
#   sudo sh packaging/install-server.sh --public-url https://ops.example.org    # first installation
#   sudo sh packaging/install-server.sh                                         # upgrade: new binaries and dashboard
# It never overwrites /etc/opspilot/server.env or anything in /var/lib/opspilot-server, and never starts, stops or
# restarts the service: it prints what to run next. Back up before an upgrade (docs/backup-and-restore.md).
set -eu

fail() { echo "install-server.sh: $*" >&2; exit 1; }

url=
while [ $# -gt 0 ]; do
  case $1 in
    --public-url) [ $# -ge 2 ] || fail "--public-url needs a value"; url=$2; shift 2 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) fail "unknown argument: $1 (see --help)" ;;
  esac
done

here=$(cd "$(dirname "$0")" && pwd)
src=$(dirname "$here")
[ "$(id -u)" -eq 0 ] || fail "run as root (sudo)"
[ -d /run/systemd/system ] || fail "systemd is not running on this host; see docs/installation.md for the container"
for f in opspilot-server opspilot; do
  [ -f "$src/$f" ] || fail "no $src/$f: run this from an extracted release archive"
done
[ -f "$src/web/index.html" ] || fail "no $src/web/index.html: run this from an extracted release archive"
version=$("$src/opspilot-server" --version) || fail "$src/opspilot-server does not run on this host (wrong architecture?)"
case $url in
  "") ;;
  # The host is put in a systemd environment file: no spaces, quotes or other specials.
  https://*) printf '%s\n' "$url" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$' \
    || fail "--public-url must be https://host[:port], got: $url" ;;
  *) fail "--public-url must start with https:// (the address users open at the HTTPS proxy)" ;;
esac
if [ ! -f /etc/opspilot/server.env ] && [ -z "$url" ]; then
  fail "first installation: pass --public-url https://… (the address users open)"
fi

if ! id opspilot-server >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/opspilot-server --shell /usr/sbin/nologin opspilot-server
fi

# Replace each file by renaming a complete copy over it: a running server keeps its old binary until it restarts.
for f in opspilot-server opspilot; do
  install -m 0755 "$src/$f" "/usr/local/bin/.$f.new"
  mv -f "/usr/local/bin/.$f.new" "/usr/local/bin/$f"
done
install -d -m 0755 /usr/share/opspilot
rm -rf /usr/share/opspilot/web.new
cp -R "$src/web" /usr/share/opspilot/web.new
chmod -R u=rwX,go=rX /usr/share/opspilot/web.new
rm -rf /usr/share/opspilot/web.old
if [ -d /usr/share/opspilot/web ]; then mv /usr/share/opspilot/web /usr/share/opspilot/web.old; fi
mv /usr/share/opspilot/web.new /usr/share/opspilot/web
rm -rf /usr/share/opspilot/web.old

[ -d /etc/opspilot ] || install -d -m 0750 /etc/opspilot
if [ -f /etc/opspilot/server.env ]; then
  [ -z "$url" ] || echo "note: /etc/opspilot/server.env exists and was not changed (--public-url ignored)"
else
  (umask 027; cat > /etc/opspilot/server.env.new) <<EOF
# OpsPilot control plane settings (docs/configuration.md). The unit reads this file; restart after a change.
OPSPILOT_BIND=127.0.0.1:8080
OPSPILOT_BEHIND_PROXY=true
OPSPILOT_PUBLIC_URL=$url
EOF
  mv /etc/opspilot/server.env.new /etc/opspilot/server.env
fi

unit=/etc/systemd/system/opspilot-server.service
if [ -f "$unit" ] && ! cmp -s "$here/systemd/opspilot-server.service" "$unit"; then
  cp -p "$unit" "$unit.bak"
  echo "note: the previous unit is kept as $unit.bak (put local changes in 'systemctl edit opspilot-server')"
fi
install -m 0644 "$here/systemd/opspilot-server.service" "$unit"
systemctl daemon-reload

echo
echo "Installed $version."
if systemctl is-active --quiet opspilot-server; then
  # Until the restart, the data directory keeps its owner (before 4.1: opspilot); systemd hands it over at the start.
  owner=$(stat -c %U /var/lib/opspilot-server 2>/dev/null || echo opspilot-server)
  case $owner in ""|*[!a-z0-9_-]*) owner=opspilot-server ;; esac
  echo "The running server still uses the previous version. Back up (backups do not change the database), then restart:"
  echo "  sudo install -d -o $owner -g $owner -m 0700 /var/backups/opspilot"
  echo "  sudo -u $owner opspilot-server backup --data-dir /var/lib/opspilot-server --out /var/backups/opspilot/pre-upgrade-\$(date +%F-%H%M)"
  echo "  sudo systemctl restart opspilot-server"
  if [ "$owner" != opspilot-server ]; then
    echo "  sudo chown -R opspilot-server: /var/backups/opspilot     # the server now runs as opspilot-server"
  fi
else
  cat <<'MSG'
Next:
  sudo systemctl enable --now opspilot-server
  sudo journalctl -u opspilot-server | grep -A2 "setup token"     # first start only
Put an HTTPS reverse proxy for the public URL in front of 127.0.0.1:8080 (docs/installation.md).
MSG
fi
