#!/usr/bin/env bash
# Installs or updates the dashboard and replay app on a honeypot droplet. The honeypot is not touched.
# Usage: scripts/deploy-monitoring.sh <droplet-ip> [--reload-history]
#   --reload-history  rebuild the dashboard's copy of the events from the honeypot's log
set -euo pipefail
cd "$(dirname "$0")/../monitoring"
host=${1:?Usage: deploy-monitoring.sh <droplet-ip> [--reload-history]}
reload=${2:-}
[[ -z $reload || $reload == --reload-history ]] || { echo "Unknown option: $reload"; exit 1; }
# SSH_OPTS is optional, for example SSH_OPTS="-i ~/.ssh/other_key"
# shellcheck disable=SC2206
ssh=(ssh -p 22022 ${SSH_OPTS:-} "root@$host")

python3 make-dashboard.py
# Fill config.alloy with the private bait in a temporary folder (see scripts/bait.py)
python3 ../scripts/bait.py check
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
python3 ../scripts/bait.py render . "$stage/monitoring"
mkdir -p "$stage/monitoring/decoys"
python3 ../scripts/bait.py json > "$stage/monitoring/decoys/bait.json"
COPYFILE_DISABLE=1 tar --exclude .env --exclude geoip --exclude __pycache__ -cf - -C "$stage/monitoring" . |
  "${ssh[@]}" 'mkdir -p /opt/monitoring && tar --no-same-owner -xf - -C /opt/monitoring 2>/dev/null'

"${ssh[@]}" "RELOAD='$reload' bash -s" <<'REMOTE'
set -euo pipefail
cd /opt/monitoring
[ -f .env ] || (umask 077; echo "GF_SECURITY_ADMIN_PASSWORD=$(openssl rand -hex 16)" > .env)
mkdir -p geoip
fetch() { # monthly DB-IP Lite file; falls back to last month's
  [ -n "$(find geoip -name "$1.mmdb" -mtime -30)" ] && return
  for month in "$(date +%Y-%m)" "$(date -d "$(date +%Y-%m-15) -1 month" +%Y-%m)"; do
    if curl -fsSL "https://download.db-ip.com/free/dbip-$1-lite-$month.mmdb.gz" | gunzip > "geoip/$1.tmp"; then
      mv "geoip/$1.tmp" "geoip/$1.mmdb"; return
    fi
  done
  [ -f "geoip/$1.mmdb" ] || { echo "Could not download the $1 database"; exit 1; }
}
fetch country; fetch asn
mkdir -p /opt/honeypot/mcp-log
python3 replies.py /opt/honeypot/src/configurations/services decoys/replies.json
chown 65534:65534 decoys/bait.json && chmod 400 decoys/bait.json   # the replay app's user
docker compose config -q
docker compose pull -q
if [ -n "$RELOAD" ]; then
  docker compose down
  docker volume rm -f monitoring_loki monitoring_alloy
fi
docker compose up -d --force-recreate
python3 check.py
REMOTE
