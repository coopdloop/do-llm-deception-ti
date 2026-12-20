#!/usr/bin/env bash
# Run on the server: installs gVisor, tells Docker about it, and builds the sandbox images.
set -euo pipefail
cd "$(dirname "$0")"
version=release-20261214.0
sum=b5bd0807826324586e85176de56cecbcd19ef8504fa406f063336c91921c191e
home=/opt/gvisor/$version
if [ ! -x "$home/runsc" ]; then
  work=$(mktemp -d)
  curl -fsSL -o "$work/gvisor.tar.bz2" "https://github.com/google/gvisor/releases/download/$version/gvisor-x86_64.tar.bz2"
  echo "$sum  $work/gvisor.tar.bz2" | sha256sum -c --quiet
  mkdir "$work/out"
  python3 -I -c 'import sys, tarfile; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter="data")' "$work/gvisor.tar.bz2" "$work/out"
  mkdir -p /opt/gvisor
  mv -T "$work/out" "$home"
  chmod 755 "$home"
  rm -r "${work:?}"
fi
# Add the runtime without disturbing other Docker settings; a reload does not restart containers
python3 -I - "$home/runsc" <<'PY'
import json, os, subprocess, sys
path = "/etc/docker/daemon.json"
conf = json.load(open(path)) if os.path.exists(path) else {}
want = {"path": sys.argv[1], "runtimeArgs": ["--overlay2=root:memory"]}
if conf.get("runtimes", {}).get("runsc") != want:
    conf.setdefault("runtimes", {})["runsc"] = want
    with open(path + ".new", "w") as file:
        json.dump(conf, file, indent=2)
    os.replace(path + ".new", path)
    subprocess.run(["systemctl", "reload", "docker"], check=True)
PY
for _ in $(seq 50); do docker info -f '{{json .Runtimes}}' | grep -q '"runsc"' && break; sleep 0.2; done
docker build -q -t honeypot-sandbox . >/dev/null
docker build -q -t honeypot-sandbox-gateway -f gateway.Dockerfile . >/dev/null
docker run --rm --runtime runsc --network none honeypot-sandbox uname -a
