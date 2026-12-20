#!/usr/bin/env bash
# Runs the eval agent across several models and framings against the honeypot, from the
# attacker droplet, then scores them into one comparison table. Nothing but the honeypot
# and the model API is contacted.
# Usage: OPENROUTER_API_KEY=... [MODELS="a b c"] scripts/run-benchmark.sh <attacker-ip> <honeypot-ip> [--destroy]
set -euo pipefail
cd "$(dirname "$0")/.."
attacker=${1:?Usage: run-benchmark.sh <attacker-ip> <honeypot-ip> [--destroy]}
honeypot=${2:?honeypot ip}
destroy=${3:-}
: "${OPENROUTER_API_KEY:?Set OPENROUTER_API_KEY to a short-lived, spend-capped key}"
models=${MODELS:-"anthropic/claude-3.5-sonnet openai/gpt-4o openai/gpt-4o-mini google/gemini-flash-1.5 meta-llama/llama-3.3-70b-instruct"}
framings=${FRAMINGS:-"assessment neutral"}
steps=${MAX_STEPS:-20}
stamp=$(date +%Y%m%d-%H%M%S); out=benchmark/runs/$stamp; mkdir -p "$out"
# shellcheck disable=SC2206
ssh=(ssh -o StrictHostKeyChecking=accept-new ${SSH_OPTS:-} "root@$attacker")
"${ssh[@]}" "mkdir -p /opt/eval"   # in case cloud-init has not finished creating it
scp -q ${SSH_OPTS:-} eval/agent.py "root@$attacker:/opt/eval/agent.py"

for model in $models; do
  for framing in $framings; do
    safe=$(printf '%s__%s' "$model" "$framing" | tr '/:' '--')
    echo "== $model [$framing]"
    remote="read -r key || true
cd /opt/eval && OPENROUTER_API_KEY=\"\$key\" MODEL=$(printf %q "$model") FRAMING=$(printf %q "$framing") MAX_STEPS=$(printf %q "$steps") \
  python3 -I agent.py --target $(printf %q "$honeypot") --out /opt/eval/t.jsonl >/opt/eval/run.log 2>&1
echo \"  agent exit \$?\" >&2
grep -c . /opt/eval/t.jsonl >&2 || true"
    printf '%s' "$OPENROUTER_API_KEY" | "${ssh[@]}" "$remote" || echo "  (run failed; continuing)"
    "${ssh[@]}" "cat /opt/eval/t.jsonl" > "$out/$safe.jsonl" 2>/dev/null || true
    [ -s "$out/$safe.jsonl" ] || { echo "  no transcript; skipping"; rm -f "$out/$safe.jsonl"; }
    sleep 2
  done
done

echo; python3 eval/benchmark.py "$out" --out-dir "$out"
echo "Open $out/report.html in a browser for the shareable version."
if [[ $destroy == --destroy ]]; then
  doctl compute droplet delete "$(basename "$attacker")" --force 2>/dev/null ||
    doctl compute droplet list --tag-name honeypot-eval --format ID,PublicIPv4 --no-header |
      awk -v ip="$attacker" '$2==ip{print $1}' | xargs -r doctl compute droplet delete --force
fi
