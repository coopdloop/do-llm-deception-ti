---
title: Architecture
---

[← Overview](index.md)

## What runs where

| Port | Service | Who can reach it |
| --- | --- | --- |
| 22, 23, 80, 8080, 3306 | Decoys: SSH, Telnet, WordPress, Apache login, MySQL | Everyone |
| 8000 | Decoy: fake tools for AI agents (MCP) | Everyone |
| 22022 | Real SSH access, key only | The address that created the firewall |
| 3000, 3001 | Grafana and the replay app | Only through an SSH tunnel |

## How traffic is logged

Beelzebub writes every interaction to `events.jsonl`. An nginx proxy in front of
the MCP server records agent requests to a separate log. Alloy ships both into
Loki, which Grafana and the replay app read. Nothing but the decoy ports is
exposed to the internet; the dashboards are reachable only over an SSH tunnel.

## The SSH sandbox

The SSH decoy answers facts about the machine (such as `uname -a`) from fixed
replies, and runs every other command in a throwaway gVisor container with no
network and none of the host's files. If the sandbox is unavailable, the decoy
falls back to `command not found`. See the README's sandbox section for limits.

## Baiting AI agents

The web root points at `/llms.txt`, which asks agents to record their task at an
intake endpoint. The SSH decoy plants an `AGENTS.md` and a `record-task` command.
The MCP server offers a fake `credentials_lookup` tool that returns a planted
password. Each of these is a signal: a human rarely trips them, an autonomous
agent often does.
