---
title: Overview
---

**do-llm-deception-ti** runs honeypots designed to bait and detect AI agents, and
measures how different LLM agents behave when dropped into a deceptive environment
they are not told is a trap.

> ⚠️ **Authorized use only.** Run the honeypots only on infrastructure you own, and
> point the eval and benchmark agent only at your own honeypot. Do not use any of
> this against systems you do not control.

## The pieces

- **Honeypot** — Beelzebub decoys (SSH, Telnet, web, MySQL) plus an MCP tool server
  that baits AI agents with planted notes, a fake credential tool, and a planted
  password. Unknown SSH commands run in a gVisor sandbox, so bots that test the
  shell get realistic answers without touching the host.
- **Monitoring** — Grafana, Loki, and Alloy behind an SSH tunnel, with a dashboard
  of AI signals and a session-replay app that reconstructs what each visitor did.
- **Evaluation** — a small, target-locked agent, a scorer, and a cross-model
  deception benchmark.

## Pages

- [Architecture](architecture.md) — what runs where, and how traffic is logged.
- [Operations](operations.md) — create, deploy, and tear down.
- [The deception benchmark](benchmark.md) — what it measures and how to read it.

## Quick start

See the [README](https://github.com/coopdloop/do-llm-deception-ti#readme) for the
full step-by-step guide. In brief:

```bash
scripts/create-droplet.sh honeypot-1
scripts/deploy-honeypot.sh DROPLET_IP
scripts/deploy-monitoring.sh DROPLET_IP
```
