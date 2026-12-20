# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims
for [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-20

First public release.

### Honeypot
- Beelzebub decoys for SSH, Telnet, WordPress, an Apache login, MySQL, and an
  MCP tool server that baits AI agents (planted notes, a fake credential tool,
  a planted password).
- An nginx proxy that logs MCP requests.
- A gVisor sandbox that runs unknown SSH commands in a throwaway container, so
  bots that test the shell get realistic answers without touching the host.

### Monitoring
- Grafana, Loki, and Alloy, reachable only through an SSH tunnel.
- A dashboard of AI signals, session pace, and geography.
- A session-replay app that reconstructs a visitor's actions across every decoy,
  with page previews for web replies.

### Evaluation
- A small, target-locked agent that can be pointed at the honeypot from a
  throwaway attacker droplet whose firewall blocks all other outbound traffic.
- A scorer that rates whether the bait and detection caught the agent.
- A cross-model deception benchmark across models and two framings, with a
  shareable HTML report.
