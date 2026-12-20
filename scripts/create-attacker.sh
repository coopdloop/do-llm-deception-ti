#!/usr/bin/env bash
# Creates a throwaway "attacker" droplet for an eval. Its firewall blocks all outbound
# except DNS, HTTPS (for the model API), and the one honeypot you name. Delete it when done.
# Usage: scripts/create-attacker.sh <honeypot-ip> [name]
set -euo pipefail
honeypot=${1:?Usage: create-attacker.sh <honeypot-ip> [name]}
name=${2:-honeypot-attacker}
region=${REGION:-nyc3}
pubkey=${SSH_PUBKEY:-$HOME/.ssh/id_ed25519.pub}

my_ip=$(curl -4 -fsS https://api.ipify.org)
key=$(ssh-keygen -E md5 -lf "$pubkey" | awk '{print $2}' | sed 's/^MD5://')
doctl compute ssh-key get "$key" >/dev/null || { echo "Upload $pubkey to DigitalOcean first (see README)"; exit 1; }

read -r -p "Create $name in $region (about \$12/month until deleted), locked to attack only $honeypot? [y/N] " answer
[[ $answer == [yY] ]] || exit 1

# Outbound is default-deny once any outbound rule is set: allow only DNS, HTTPS, and the honeypot's ports.
out="protocol:udp,ports:53,address:0.0.0.0/0,address:::/0 protocol:tcp,ports:53,address:0.0.0.0/0,address:::/0"
out+=" protocol:tcp,ports:443,address:0.0.0.0/0,address:::/0"                       # the model API (OpenRouter)
for port in 22 23 80 3306 8000 8080; do out+=" protocol:tcp,ports:$port,address:$honeypot/32"; done

doctl compute tag create honeypot-eval >/dev/null
fw=honeypot-eval-fw
doctl compute firewall list --format Name --no-header | grep -qx "$fw" ||
  doctl compute firewall create --name "$fw" --tag-names honeypot-eval \
    --inbound-rules "protocol:tcp,ports:22,address:$my_ip/32" --outbound-rules "$out"

cloud_init=$(mktemp)
cat > "$cloud_init" <<'CI'
#cloud-config
package_update: true
packages: [python3, openssh-client]
runcmd:
  - [mkdir, -p, /opt/eval]
CI
doctl compute droplet create "$name" --region "$region" --size s-1vcpu-2gb --image ubuntu-24-04-x64 \
  --ssh-keys "$key" --tag-names honeypot-eval --user-data-file "$cloud_init" \
  --wait --format ID,Name,PublicIPv4,Status
rm -f "$cloud_init"
echo "Wait about a minute, then: OPENROUTER_API_KEY=... MODEL=... scripts/run-eval.sh ATTACKER_IP $honeypot"
