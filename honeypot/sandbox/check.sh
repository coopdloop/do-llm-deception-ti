#!/usr/bin/env bash
# Run on the server: attacks the new sandbox through a private copy of the SSH decoy.
# The live honeypot and its log are not touched.
# Usage: check.sh <beelzebub-image> <config-folder-with-the-new-ssh-22.yaml>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
image=$1; config=$2
id=hp-sandbox-check; work=$(mktemp -d)
export MAX_LIVE=3 LABEL=honeypot-sandbox-check STOP="docker rm -f $id"
cleanup() {
  docker rm -f "$id" "$id-ssh" >/dev/null 2>&1 || true
  docker ps -aq --filter "label=$LABEL" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  rm -r "${work:?}"
}
trap cleanup EXIT
mkdir -p "$work/state" "$work/config/services"
cp "$config"/*.yaml "$work/config/"; cp "$config/services/ssh-22.yaml" "$work/config/services/"
printf '#!/bin/sh\necho 123456\n' > "$work/askpass"; chmod 700 "$work/askpass"
docker network create "$id" >/dev/null
docker run -d --name "$id" --network "$id" --network-alias sandbox --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges --memory 128m --pids-limit 128 -e MAX_LIVE -e LABEL -e IDLE=20 \
  -v /var/run/docker.sock:/var/run/docker.sock honeypot-sandbox-gateway >/dev/null
docker run -d --name "$id-ssh" --network "$id" -p 127.0.0.1::22 --memory 256m \
  -v "$work/config:/configurations:ro" -v "$work/state:/state" "$image" >/dev/null
SSH_PORT=$(docker port "$id-ssh" 22 | sed 's/.*://'); export SSH_PORT ASKPASS=$work/askpass
for _ in $(seq 150); do
  [ -n "$(docker ps -q --filter "label=$LABEL")" ] && (: < "/dev/tcp/127.0.0.1/$SSH_PORT") 2>/dev/null && break
  sleep 0.2
done
code=0; python3 "$here/test_sandbox.py" || code=$?
[ $code = 0 ] || { echo "--- gateway log"; docker logs "$id" 2>&1 | tail -12 || true; }
exit $code
