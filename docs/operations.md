---
title: Operations
---

[← Overview](index.md)

## Create and deploy

```bash
scripts/create-droplet.sh honeypot-1       # one $12/mo droplet + firewall
scripts/deploy-honeypot.sh DROPLET_IP      # decoys, MCP proxy, SSH sandbox
scripts/deploy-monitoring.sh DROPLET_IP    # Grafana, Loki, Alloy, replay app
```

`deploy-honeypot.sh` validates the new configuration in throwaway containers,
installs and tests the sandbox on the server, backs up the previous version, runs
a health check, and rolls back if the honeypot does not come back.

## Watch what it catches

```bash
scripts/open-dashboard.sh DROPLET_IP       # tunnels Grafana (3000) and replay (3001)
```

Then open `http://localhost:3000` and `http://localhost:3001`.

## Tear down

```bash
doctl compute droplet delete honeypot-1
```

## Keeping the sandbox current

gVisor is pinned in `honeypot/sandbox/install.sh`. Update `version` and `sum`
there now and then — it is the main barrier between an attacker and the host.
