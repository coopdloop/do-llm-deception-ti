#!/usr/bin/env bash
# Opens a private tunnel to Grafana. Usage: scripts/open-dashboard.sh <droplet-ip> [local-port]
set -euo pipefail
host=${1:?Usage: open-dashboard.sh <droplet-ip> [local-port]}
port=${2:-3000}
echo "Open http://localhost:$port and log in as admin. Press Ctrl+C here to close the tunnel."
echo "Password: ssh -p 22022 root@$host cat /opt/monitoring/.env"
# shellcheck disable=SC2086
exec ssh -p 22022 ${SSH_OPTS:-} -N -L "$port:127.0.0.1:3000" "root@$host"
