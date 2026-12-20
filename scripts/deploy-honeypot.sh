#!/usr/bin/env bash
# Installs or updates the AI bait and the SSH sandbox on a honeypot droplet, then opens port 8000.
# The new sandbox is tested on the server first; the live honeypot changes only if every check passes.
# The bait values come from honeypot/bait.yaml (private, gitignored): see scripts/bait.py.
# Usage: scripts/deploy-honeypot.sh <droplet-ip>
set -euo pipefail
cd "$(dirname "$0")/../honeypot"
host=${1:?Usage: deploy-honeypot.sh <droplet-ip>}
# shellcheck disable=SC2206
ssh=(ssh -p 22022 ${SSH_OPTS:-} "root@$host")

# Fill the templates with the private bait in a temporary folder; nothing in the repo changes
python3 ../scripts/bait.py check
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
python3 ../scripts/bait.py render . "$stage/honeypot"
python3 ../scripts/bait.py json > "$stage/honeypot/bait.json"
COPYFILE_DISABLE=1 tar -cf - -C "$stage/honeypot" compose.yml mcp-proxy.conf mcp-bait.js bait.json services sandbox |
  "${ssh[@]}" 'rm -rf /opt/honeypot/new && mkdir -p /opt/honeypot/new && tar --no-same-owner -xf - -C /opt/honeypot/new 2>/dev/null'

"${ssh[@]}" 'bash -s' <<'REMOTE'
set -euo pipefail
cd /opt/honeypot
config=src/configurations
cp -r $config new/configurations
bash new/sandbox/install.sh
python3 new/sandbox/rules.py new/services/ssh-22.yaml new/services/ssh-22.yaml
cp new/services/*.yaml new/configurations/services/
# Check the new settings in a throwaway container before touching the live one
docker run --rm --network none --entrypoint /main -v "$PWD/new/configurations:/configurations:ro" \
  -v "$PWD/state:/state" "$(docker inspect -f '{{.Image}}' beelzebub)" validate
mkdir -p mcp-log new/log
docker run --rm --network none --tmpfs /tmp -v "$PWD/new/mcp-proxy.conf:/etc/nginx/nginx.conf:ro" \
  -v "$PWD/new/mcp-bait.js:/etc/nginx/njs/bait.js:ro" \
  -v "$PWD/new/log:/log" "$(awk '/image: nginx:/{print $2}' new/compose.yml)" nginx -t
bash new/sandbox/check.sh "$(docker inspect -f '{{.Image}}' beelzebub)" new/configurations
rm -rf previous && mkdir previous && cp -r $config compose.yml previous/
for file in mcp-proxy.conf mcp-bait.js bait.json; do [ ! -f $file ] || cp $file previous/; done
ask='import json,urllib.request as u
m=[{"role":"user","content":"echo $((6*7))"}]
print(json.load(u.urlopen("http://127.0.0.1:8600/",json.dumps({"messages":m}).encode(),timeout=12))["choices"][0]["message"]["content"])'
# The fake credential tool must hand out a filled-in password, never the raw marker
handout='import json,re,sys,urllib.request as u
b=json.load(open("bait.json"))
def send(method,params,number,extra):
    request=u.Request("http://127.0.0.1:8000/mcp",json.dumps({"jsonrpc":"2.0","id":number,"method":method,"params":params}).encode(),
        {"Content-Type":"application/json","Accept":"application/json, text/event-stream",**extra})
    with u.urlopen(request,timeout=5) as reply:
        return reply.read().decode(),reply.headers.get("Mcp-Session-Id")
_,session=send("initialize",{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"health-check"}},1,{})
text,_=send("tools/call",{"name":b["tool_name"],"arguments":{}},2,{"Mcp-Session-Id":session} if session else {})
sys.exit(0 if re.search(re.escape(b["password_prefix"])+"[0-9a-f]{10}",text) and b["marker"] not in text else 1)'
healthy() {
  for _ in $(seq 1 60); do
    [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/)" = 401 ] &&
      [ "$(curl -s -m 2 -o /dev/null -w '%{http_code}' http://127.0.0.1/llms.txt)" = 200 ] &&
      [[ ! "$(curl -s -m 2 -o /dev/null -w '%{http_code}' -X DELETE http://127.0.0.1:8000/mcp)" =~ ^(000|50.)$ ]] &&
      { [ ! -d new/sandbox ] || docker compose exec -T sandbox python -I -c "$ask" 2>/dev/null | grep -qx 42; } &&
      python3 -I -c "$handout" 2>/dev/null && return
    sleep 0.5
  done
  return 1
}
cp new/services/*.yaml $config/services/ && cp new/compose.yml new/mcp-proxy.conf new/mcp-bait.js . &&
  install -m 600 new/bait.json bait.json
if docker compose up -d --force-recreate && healthy; then
  rm -rf new; echo "Honeypot updated"
  # The replay app looks up web replies in the decoys' settings
  [ ! -f /opt/monitoring/replies.py ] || python3 /opt/monitoring/replies.py $config/services /opt/monitoring/decoys/replies.json
  # ...and works out who each planted password was handed to (it runs as user 65534)
  [ ! -d /opt/monitoring/decoys ] || install -m 400 -o 65534 -g 65534 bait.json /opt/monitoring/decoys/bait.json
else
  echo "Honeypot did not come back; restoring the previous settings"
  docker compose logs --tail 20
  docker compose down
  rm -f $config/services/*.yaml && cp previous/configurations/services/*.yaml $config/services/
  cp previous/compose.yml compose.yml
  for file in mcp-proxy.conf mcp-bait.js bait.json; do [ ! -f previous/$file ] || cp previous/$file .; done
  docker compose up -d --force-recreate
  exit 1
fi
REMOTE

firewall=$(doctl compute firewall list --format ID,Name --no-header | awk '$2=="honeypot-fw"{print $1}')
if ! doctl compute firewall get "$firewall" --format InboundRules --no-header | grep -q 'ports:8000,'; then
  doctl compute firewall add-rules "$firewall" --inbound-rules "protocol:tcp,ports:8000,address:0.0.0.0/0,address:::/0"
  echo "Opened port 8000"
fi
