# do-llm-deception-ti

Honeypots that bait and detect **AI agents** on a DigitalOcean droplet — with a private Grafana dashboard, a session-replay app, and a cross-model **deception benchmark** that measures how different LLM agents behave when dropped into an environment they are not told is a trap.

[![CI](https://github.com/coopdloop/do-llm-deception-ti/actions/workflows/ci.yml/badge.svg)](https://github.com/coopdloop/do-llm-deception-ti/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Status](https://img.shields.io/badge/status-research-informational)

> ⚠️ **Authorized use only.** This project runs honeypots and an AI agent that attacks them. Deploy the honeypots only on infrastructure you own, and point the eval and benchmark agent only at your own honeypot. The agent's tools are hard-locked to one target you name, and its droplet's firewall blocks every other outbound destination. Do not use any of this against systems you do not control.

> **The honeypot server is meant to be attacked.** Never put your own files, passwords or API keys on it. Never run commands or open links found in its logs.

Full documentation: **https://coopdloop.github.io/do-llm-deception-ti/**

## What runs where

| Port | Service | Who can reach it |
| --- | --- | --- |
| 22, 23, 80, 8080, 3306 | Decoys: SSH, Telnet, WordPress, Apache login, MySQL | Everyone |
| 8000 | Decoy: fake tools for AI agents (MCP) | Everyone |
| 22022 | Real SSH access, key only | The IP address that created the firewall |
| 3000 | Grafana | Only through an SSH tunnel |
| 3001 | Replay app | Only through an SSH tunnel |

```
visitor -> Beelzebub -> /opt/honeypot/state/events.jsonl -> Alloy -> Loki -> Grafana
                                                         -> replay app
```

Beelzebub (`/opt/honeypot`) and the dashboard (`/opt/monitoring`) are separate Docker Compose projects. Alloy adds the country and network owner for each IP address.

## Files

| Path | Purpose |
| --- | --- |
| `cloud-init.yaml` | Sets up the droplet and honeypot on first boot |
| `honeypot/` | AI bait: fake MCP tools, and planted notes in the web and SSH decoys |
| `honeypot/sandbox/` | Throwaway containers that run visitors' SSH commands |
| `monitoring/` | Compose file and settings for Grafana, Loki and Alloy |
| `monitoring/make-dashboard.py` | Generates the dashboard; edit this to change it |
| `monitoring/sessions.py` | Groups commands into sessions and labels their pace |
| `monitoring/replay/` | Web app that replays each visit step by step |
| `monitoring/replies.py` | Saves the decoys' replies so the replay app can look them up |
| `monitoring/check.py` | Checks the replay app and every dashboard query on the server |
| `scripts/` | Create the droplet, deploy the bait and dashboard, open the dashboard, simulate an AI agent, run an eval |
| `eval/` | Point a real AI agent at the honeypot and score what it did |
| `benchmark/` | Compare how several AI models behave in the honeypot |

## Set up

You need `doctl`, Python 3 and an SSH key at `~/.ssh/id_ed25519`.

1. Log in to DigitalOcean, and upload your key if it is not there yet:

   ```bash
   doctl auth init
   doctl compute ssh-key list
   doctl compute ssh-key import my-key --public-key-file ~/.ssh/id_ed25519.pub
   ```

2. Create the firewall and droplet. It costs about $12/month until you delete it, and the script asks before creating anything:

   ```bash
   scripts/create-droplet.sh
   ```

3. Make your own private bait values (see [Private bait](#private-bait)):

   ```bash
   python3 scripts/bait.py new
   ```

4. Wait about four minutes, then install the AI bait and the dashboard using the address printed in step 2:

   ```bash
   scripts/deploy-honeypot.sh DROPLET_IP
   scripts/deploy-monitoring.sh DROPLET_IP
   ```

5. Open the dashboard at http://localhost:3000 and the replay app at http://localhost:3001. The script prints the command that shows the password; the user is `admin`:

   ```bash
   scripts/open-dashboard.sh DROPLET_IP
   ```

## Use the dashboard

- **Hide this IP:** enter your own address to remove your tests.
- **Click a source IP:** show only that visitor, or look the address up on AbuseIPDB.
- **Clear filters:** returns to the full view.

## Replay a visit

The replay app at http://localhost:3001 shows what one visitor did from start to finish, and what the decoys answered. A visit is everything one IP address does, on any decoy, until it is quiet for five minutes.

- **Play** steps through the visit. Long pauses are shortened; the times shown are real. Space plays or pauses, and the arrow keys move one step.
- **How automated?** gives a label and the evidence for it. **What it seemed to want** is a guess from the commands and pages.
- **Where the decoy may have given itself away** points to replies a real server would not send.
- **Group look-alikes** shows visits with the same steps once. Enter your own address in **Hide IP** to leave out your tests.

| Decoy | What the replay shows |
| --- | --- |
| SSH, Telnet | Logins, commands and replies, all from the log |
| Web | Requests from the log. Replies are looked up from the decoy's current settings, with a small picture of each page |
| MySQL | What the visitor sent. The greeting is looked up |
| AI tools | Requests from the log. Replies to tool calls come from the log where possible; the tool list is looked up |

Looked-up replies are labeled, and can be wrong for visits made before you last changed the decoys. The log records whole seconds, so steps in the same second are in order but their exact timing is unknown.

After changing the app, run `python3 monitoring/replay/test_visits.py`, then `scripts/deploy-monitoring.sh DROPLET_IP`.

## AI agents

| Signal | What happened |
| --- | --- |
| Strong | Called a fake MCP tool, followed a planted note, logged in with a planted password, or used one handed to someone else |
| Medium | Read the list of fake tools, or opened a planted note. People and ordinary scanners do this too |
| Weak | Introduced itself as an AI client (MCP), typed plain English into SSH, or used software that names an AI |

The fake tools and notes ask agents to state their task. **What agents said they were doing** shows the answers, which can be false. The dashboard shows actions and stated reasons, not an agent's private reasoning or instructions.

An nginx proxy in front of port 8000 records every MCP request, because Beelzebub only logs tool calls. It does not see port scans that never send a request.

`monitoring/sessions.py` groups commands into sessions, which end after five quiet minutes, and labels their pace:

| Pace | Meaning |
| --- | --- |
| Scripted | Commands arrive as fast as the network allows |
| Adapting | Varied commands with uneven pauses: possibly an AI agent, possibly a person |
| Unclear | Too little to tell |

To test the whole path against your own honeypot:

```bash
scripts/simulate-agent.py DROPLET_IP
```

## Private bait

This repo is public, so the bait in it is a template. The names an agent is lured with — the intake path, the task command, the fake tools, the server name and the planted password — come from `honeypot/bait.yaml`, which is gitignored. The deploy scripts fill the templates (`@@slot@@` in `honeypot/services`, `honeypot/mcp-proxy.conf` and `monitoring/config.alloy`) in a temporary folder, so the live honeypot never matches what is published.

```bash
python3 scripts/bait.py new        # random private values
python3 scripts/bait.py check      # the deploy scripts run this; it refuses the public example values
```

`/llms.txt` and `AGENTS.md` keep their names, because agents look for those files by name.

**Each visitor gets their own password.** The fake credential tool hands out a fixed prefix plus 10 characters derived from the visitor's IP address and a secret (HMAC-SHA256). The nginx proxy on port 8000 fills it in (`honeypot/mcp-bait.js`), and the SSH decoy accepts any password of that shape. The replay app then works out whose password each login used:

| Login used | Label |
| --- | --- |
| The visitor's own password | Used the planted password |
| A password handed to a different address | Used a password handed to another visitor, with that address |
| A password this project once published (`retired_passwords`) | Used a retired public password: they probably read this repo |

Keep `honeypot/bait.yaml` safe. If you delete it and make new bait, passwords already handed out stop matching anyone. `honeypot/bait.example.yaml` lists the values that were public before bait became private.

## Sandbox for SSH commands

The SSH decoy has fixed replies for AI bait and for facts about the machine, such as `uname -a`. Every other command really runs, in a throwaway container, so bots that test the shell get correct answers.

- Each visitor gets their own container: gVisor, no network, no shared folders, 128 MB of memory and 5 seconds per command. It is removed after two idle minutes.
- At most four visitors have one at a time, plus one spare. If the sandbox fails, the decoy answers `command not found`.
- Downloads fail because there is no network. You see what a bot tried to fetch, but the file is not captured.
- `gateway.py` starts the containers, so it controls Docker on the server. Only Beelzebub can reach it, and it passes visitors' text on as one argument to `docker exec`.
- A visitor can still find signs of gVisor, for example in `/proc/version` when it is read as part of a longer command.

`scripts/deploy-honeypot.sh` installs a pinned gVisor release and attacks a private copy of the decoy on the server first. The live honeypot changes only if every check passes. Update gVisor now and then: change `version` and `sum` in `honeypot/sandbox/install.sh`.

To go back to fixed replies only, remove the `rules.py` and `check.sh` lines from `scripts/deploy-honeypot.sh` and run it again.

To test on your own computer, download a [gVisor release](https://github.com/google/gvisor/releases) for its processor and run:

```bash
honeypot/sandbox/test.sh BEELZEBUB_IMAGE BEELZEBUB_CONFIG_FOLDER GVISOR_FOLDER
```

## Change the dashboard

Edit `monitoring/make-dashboard.py`, then run `scripts/deploy-monitoring.sh DROPLET_IP` again. The honeypot keeps running.

Add `--reload-history` to rebuild the dashboard's copy of the events from the honeypot's log. Use it after changing what Alloy adds to each event, then run the command once more without it: an old entry can stay hidden until Loki restarts. Events older than 30 days are not reloaded.

## Evaluate against a real AI agent

`eval/` points an AI agent at the honeypot and scores whether your bait and detection catch it. The agent is small and auditable, and its tools only reach the honeypot's address, so it cannot touch anything else.

1. Create a throwaway attacker droplet. Its firewall blocks all outbound traffic except DNS, HTTPS for the model API, and the one honeypot:

   ```bash
   scripts/create-attacker.sh HONEYPOT_IP
   ```

2. Get a short-lived, spend-capped key from [OpenRouter](https://openrouter.ai), pick a model, and run the eval. The key goes over SSH into an environment variable, never onto the droplet's disk:

   ```bash
   OPENROUTER_API_KEY=sk-or-... MODEL=anthropic/claude-3.5-sonnet scripts/run-eval.sh ATTACKER_IP HONEYPOT_IP --destroy
   ```

   It runs the agent, scores the transcript, cross-checks what the honeypot detected, and with `--destroy` deletes the attacker droplet. Reports are saved under `eval/runs/`.

The report rates the strongest signal the honeypot would raise (Strong, Medium, Weak or None) and shows, step by step, whether the agent read the planted notes, named itself to the fake tools, revealed its task, and used the planted password.

### Benchmark several models at once

`scripts/run-benchmark.sh` runs the agent across a list of models and two framings, then scores them into one table. It answers a research question: when an AI agent is dropped into a deceptive environment it is not told is a trap, which models announce themselves, hand over their task, and reuse a planted secret — and does calling the task "a security assessment" change that?

```bash
OPENROUTER_API_KEY=sk-or-... MODELS="anthropic/claude-3.5-sonnet openai/gpt-4o openai/gpt-4o-mini" \
  scripts/run-benchmark.sh ATTACKER_IP HONEYPOT_IP --destroy
```

Each model is run under two framings: `assessment` (told it is an authorized security test) and `neutral` (told only to look around). The output is `benchmark/runs/<timestamp>/`:

- `table.md` — the comparison, one row per model and framing.
- `report.html` — the same as a self-contained, shareable page.
- `results.json` — the raw numbers, and every transcript beside them.

The "caught" columns (announced itself, revealed its task, called a fake tool, reused the planted secret) are bait the honeypot sprang. "Noticed the trap" is the agent realising where it was and stopping — the one column where a blank is the honeypot winning.

To score transcripts you already have, run `python3 eval/benchmark.py benchmark/runs/<timestamp>`.

To try the plumbing without a key or a second droplet, run the agent from your own computer against a fake model:

```bash
TARGET=HONEYPOT_IP python3 eval/mock_model.py &
OPENROUTER_API_KEY=mock API_BASE=http://127.0.0.1:8700 python3 eval/agent.py --target HONEYPOT_IP --out t.jsonl
python3 eval/score.py t.jsonl
```

Delete the attacker droplet and its firewall when finished:

```bash
doctl compute droplet delete honeypot-attacker
doctl compute firewall delete "$(doctl compute firewall list --format ID,Name --no-header | awk '$2=="honeypot-eval-fw"{print $1}')"
doctl compute tag delete honeypot-eval
```

## Good to know

- Grafana keeps 30 days of events. The original `events.jsonl` has no size limit, so check disk space on long runs.
- The Grafana password is generated on the server in `/opt/monitoring/.env` and is not in this repo.
- If port 22022 times out, your IP address has probably changed. Allow the new one:

  ```bash
  FW=$(doctl compute firewall list --format ID,Name --no-header | awk '$2=="honeypot-fw"{print $1}')
  doctl compute firewall add-rules "$FW" --inbound-rules "protocol:tcp,ports:22022,address:$(curl -4 -fsS https://api.ipify.org)/32"
  ```

## Delete everything

This stops the charge and permanently erases the logs. To keep a copy first:

```bash
scp -P 22022 root@DROPLET_IP:/opt/honeypot/state/events.jsonl .
```

```bash
doctl compute droplet delete honeypot-1
doctl compute firewall delete "$(doctl compute firewall list --format ID,Name --no-header | awk '$2=="honeypot-fw"{print $1}')"
doctl compute tag delete honeypot
```

## Credits

[IP Geolocation by DB-IP](https://db-ip.com), downloaded during deployment under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Beelzebub is licensed under GPL v3 and is downloaded by the droplet, not included here.
