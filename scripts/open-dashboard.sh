#!/usr/bin/env bash
# Opens a private tunnel to Grafana and the replay app.
# Usage: scripts/open-dashboard.sh <droplet-ip> [grafana-port] [replay-port]
set -euo pipefail
host=${1:?Usage: open-dashboard.sh <droplet-ip> [grafana-port] [replay-port]}
port=${2:-3000}
replay=${3:-3001}
echo "Dashboard: http://localhost:$port (log in as admin)"
echo "Replay:    http://localhost:$replay (no login)"
echo "Password:  ssh -p 22022 root@$host cat /opt/monitoring/.env"
echo "Press Ctrl+C here to close the tunnel."
# shellcheck disable=SC2086
exec ssh -p 22022 ${SSH_OPTS:-} -N -o ExitOnForwardFailure=yes \
  -L "127.0.0.1:$port:127.0.0.1:3000" -L "127.0.0.1:$replay:127.0.0.1:3001" "root@$host"
