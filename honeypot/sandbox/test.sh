#!/usr/bin/env bash
# Tests the sandbox on your own computer, inside one capped container. Nothing is deployed.
# Usage: honeypot/sandbox/test.sh <beelzebub-image> <beelzebub-config-folder> <gvisor-folder> [events.jsonl]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
image=${1:?beelzebub image}; config=$(cd "${2:?config folder}" && pwd); gvisor=$(cd "${3:?folder with runsc}" && pwd)
export LOG=${4:-} MAX_LIVE=3
id=hp-sandbox-test; work=$(mktemp -d)
cleanup() { docker rm -f -v "$id" "$id-ssh" >/dev/null 2>&1 || true; docker network rm "$id" >/dev/null 2>&1 || true; rm -rf "${work:?}"; }
trap cleanup EXIT
cleanup; mkdir -p "$work/state"; cp -R "$config" "$work/config"
printf '#!/bin/sh\necho 123456\n' > "$work/askpass"; chmod 700 "$work/askpass"
echo '{"runtimes":{"runsc":{"path":"/gvisor/runsc","runtimeArgs":["--overlay2=root:memory"]}}}' > "$work/daemon.json"
docker build -q -t honeypot-sandbox "$here" >/dev/null &
built=$!
printf 'FROM docker:dind\nRUN apk add --no-cache python3 py3-yaml\n' | docker build -q -t "$id" - >/dev/null
wait $built
docker network create "$id" >/dev/null
docker run -d --privileged --name "$id" --network "$id" --network-alias sandbox --memory 3g --memory-swap 3g --cpus 3 --pids-limit 2000 \
  -e MAX_LIVE=$MAX_LIVE -e IDLE=20 -v "$work/daemon.json:/etc/docker/daemon.json:ro" -v "$gvisor:/gvisor:ro" -v "$here:/code:ro" -v "$work:/work" \
  "$id" dockerd --host=unix:///var/run/docker.sock >/dev/null
until docker exec "$id" docker info >/dev/null 2>&1; do
  [ "$(docker inspect -f '{{.State.Running}}' "$id")" = true ] || { docker logs "$id" 2>&1 | tail -20; exit 1; }
  sleep 0.2
done
docker save honeypot-sandbox | docker exec -i "$id" docker load >/dev/null
docker exec "$id" docker run --rm --runtime runsc --network none honeypot-sandbox uname -a
docker exec -i "$id" sh -c 'cat > /tmp/in.yaml && python3 /code/rules.py /tmp/in.yaml /work/ssh-22.yaml' < "$here/../services/ssh-22.yaml"
find "$work/config/services" -type f -delete; cp "$work/ssh-22.yaml" "$work/config/services/"
docker exec -d "$id" sh -c 'python3 -u /code/gateway.py > /work/gateway.log 2>&1'
docker run -d --name "$id-ssh" --network "$id" -p 127.0.0.1::22 --memory 256m -v "$work/config:/configurations:ro" -v "$work/state:/state" "$image" >/dev/null
SSH_PORT=$(docker port "$id-ssh" 22 | sed 's/.*://'); export SSH_PORT BOX=$id ASKPASS=$work/askpass STOP="docker exec $id pkill -f gateway.py"
for _ in $(seq 100); do
  grep -q ready "$work/gateway.log" 2>/dev/null && nc -z 127.0.0.1 "$SSH_PORT" 2>/dev/null &&
    [ -n "$(docker exec "$id" docker ps -q --filter label=honeypot-sandbox)" ] && break
  sleep 0.2
done
code=0; python3 "$here/test_sandbox.py" || code=$?
echo "--- gateway log"; sort "$work/gateway.log" | uniq -c | tail -12
exit $code
