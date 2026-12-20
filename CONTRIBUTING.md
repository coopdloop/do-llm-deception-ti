# Contributing

Thanks for your interest. This is a security-research project; please read the
authorized-use note in the README and [SECURITY.md](SECURITY.md) before running
anything.

## Ground rules
- Only run the honeypots on infrastructure you own, and point the eval or
  benchmark agent only at your own honeypot.
- Never commit secrets, API keys, or real droplet addresses. The repository is
  scanned, and `eval/runs/` and `benchmark/runs/` are gitignored for this reason.

## Making a change
1. Keep shell scripts `bash -n`- and `shellcheck`-clean, and Python
   `python -m py_compile`-clean. CI runs all three.
2. Prefer small, reviewable commits with a one-line summary and a short body.
3. Update the README and the docs under `docs/` when behavior changes.

## Running the checks locally
```bash
find . -name '*.py' -print0 | xargs -0 -n1 python3 -m py_compile
for f in scripts/*.sh honeypot/sandbox/*.sh; do bash -n "$f"; done
```
