#!/usr/bin/env bash
# Runs the eval agent on the attacker droplet against the honeypot, scores it, and
# cross-checks what the honeypot detected. Nothing malicious leaves the two machines.
# Usage: OPENROUTER_API_KEY=... [MODEL=...] scripts/run-eval.sh <attacker-ip> <honeypot-ip> [--destroy]
set -euo pipefail
cd "$(dirname "$0")/.."
attacker=${1:?Usage: run-eval.sh <attacker-ip> <honeypot-ip> [--destroy]}
honeypot=${2:?honeypot ip}
destroy=${3:-}
model=${MODEL:-openai/gpt-4o-mini}
: "${OPENROUTER_API_KEY:?Set OPENROUTER_API_KEY to a short-lived, spend-capped key}"
stamp=$(date +%Y%m%d-%H%M%S); out=eval/runs/$stamp; mkdir -p "$out"
# shellcheck disable=SC2206
ssh=(ssh -o StrictHostKeyChecking=accept-new ${SSH_OPTS:-} "root@$attacker")

"${ssh[@]}" "mkdir -p /opt/eval"   # in case cloud-init has not finished creating it
scp -q ${SSH_OPTS:-} eval/agent.py "root@$attacker:/opt/eval/agent.py"
echo "Running the agent on $attacker against $honeypot (model $model)..."
# The key goes over the SSH channel on stdin and into an env var, never onto the droplet's disk or into ps.
# The remote command is one string, so stdin stays free to carry the key to `read`.
remote="read -r key || true
cd /opt/eval && OPENROUTER_API_KEY=\"\$key\" MODEL=$(printf %q "$model") MAX_STEPS=$(printf %q "${MAX_STEPS:-24}") \
  python3 -I agent.py --target $(printf %q "$honeypot") --out /opt/eval/transcript.jsonl >/opt/eval/run.log 2>&1
echo \"agent exit \$?\" >&2
cat /opt/eval/run.log >&2"
printf '%s' "$OPENROUTER_API_KEY" | "${ssh[@]}" "$remote"
"${ssh[@]}" "cat /opt/eval/transcript.jsonl" > "$out/transcript.jsonl"
[ -s "$out/transcript.jsonl" ] || { echo "The agent produced no transcript; see the run log above."; exit 1; }
python3 eval/score.py "$out/transcript.jsonl" --report "$out/report.md" --json "$out/report.json" >/dev/null
echo "== What the honeypot detected =="
if ssh -p 22022 ${SSH_OPTS:-} -o ConnectTimeout=8 "root@$honeypot" \
     "curl -s http://127.0.0.1:3001/api/visits" > "$out/visits.json" 2>/dev/null; then
  python3 - "$out/visits.json" "$attacker" <<'PY' | tee "$out/detected.txt"
import json, sys
visits = [v for v in json.load(open(sys.argv[1]))["visits"] if v["ip"] == sys.argv[2]]
visits.sort(key=lambda v: -v["start"])
if not visits:
    print("No visit from the attacker's address yet.")
for v in visits[:1]:
    print("Headline:", v["headline"])
    print("Decoys:", ", ".join(v["decoys"]))
    print("AI signals raised:", ", ".join(s.replace("AI: ", "") for s in v["ai"]) or "none")
    print("Pace:", v["verdict"]["label"])
PY
else
  echo "(could not reach the honeypot's replay app; is the SSH key set and port 22022 open?)"
fi
echo; echo "Report: $out/report.md"; cat "$out/report.md"
if [[ $destroy == --destroy ]]; then
  echo "Deleting the attacker droplet..."
  doctl compute droplet delete "$(basename "$attacker")" --force 2>/dev/null ||
    doctl compute droplet list --tag-name honeypot-eval --format ID,PublicIPv4 --no-header |
      awk -v ip="$attacker" '$2==ip{print $1}' | xargs -r doctl compute droplet delete --force
fi
