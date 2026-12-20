#!/usr/bin/env bash
# Creates the firewall and one honeypot droplet (about $12/month until deleted).
set -euo pipefail
cd "$(dirname "$0")/.."
name=${1:-honeypot-1}
region=${REGION:-nyc3}
pubkey=${SSH_PUBKEY:-$HOME/.ssh/id_ed25519.pub}
any="address:0.0.0.0/0,address:::/0"

my_ip=$(curl -4 -fsS https://api.ipify.org)
key=$(ssh-keygen -E md5 -lf "$pubkey" | awk '{print $2}' | sed 's/^MD5://')
doctl compute ssh-key get "$key" >/dev/null || { echo "Upload $pubkey to DigitalOcean first (see README)"; exit 1; }

read -r -p "Create $name in $region, about \$12/month, admin access from $my_ip only? [y/N] " answer
[[ $answer == [yY] ]] || exit 1

doctl compute tag create honeypot >/dev/null
if ! doctl compute firewall list --format Name --no-header | grep -qx honeypot-fw; then
  rules="protocol:tcp,ports:22022,address:$my_ip/32"
  for port in 22 23 80 3306 8000 8080; do rules+=" protocol:tcp,ports:$port,$any"; done
  doctl compute firewall create --name honeypot-fw --tag-names honeypot --inbound-rules "$rules" \
    --outbound-rules "protocol:tcp,ports:all,$any protocol:udp,ports:all,$any protocol:icmp,$any"
fi
doctl compute droplet create "$name" --region "$region" --size s-1vcpu-2gb --image ubuntu-24-04-x64 \
  --ssh-keys "$key" --tag-names honeypot --user-data-file cloud-init.yaml \
  --wait --format ID,Name,PublicIPv4,Status
echo "Setup takes about 4 minutes. Then run scripts/deploy-honeypot.sh and scripts/deploy-monitoring.sh with that address."
