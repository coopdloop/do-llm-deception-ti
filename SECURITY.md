# Security policy

## Scope and intent
This project deliberately runs vulnerable-looking honeypots and an AI agent that
attacks them. It is for assessing infrastructure **you own and control**. The
attacker agent's tools are hard-locked to a single target you name, and the
attacker droplet's firewall blocks every outbound destination except that target
and the model API. Do not point any of it at systems you do not control.

## Reporting a vulnerability
If you find a security issue in this code — for example a way the sandbox or the
agent could affect a host or a third party beyond its intended target — please
open a **private security advisory** through GitHub
("Security" → "Report a vulnerability") rather than a public issue. Include steps
to reproduce and the impact you observed.

## Handling secrets
Never commit API keys, droplet credentials, or real addresses. The eval and
benchmark pass OpenRouter keys over SSH into an environment variable and never
write them to disk; `eval/runs/` and `benchmark/runs/` are gitignored.
