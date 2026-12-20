"""Turns services/ssh-22.yaml into a version that sends unknown commands to the sandbox.

Usage: rules.py <ssh-22.yaml> <output.yaml> [gateway-url]
"""
import re, sys
import yaml

conf = yaml.safe_load(open(sys.argv[1]))
# Keep the AI bait, and facts about the machine that a sandbox would give away
KEEP = re.compile(r"uname|/proc/cpuinfo|/proc/version|lscpu|free|df\\|ifconfig|docker")
conf["commands"] = [c for c in conf["commands"] if c.get("name") or KEEP.search(c["regex"])]
conf["commands"].append({"regex": r"(?s)^(.+)$", "name": "sandbox", "plugin": "LLMHoneypot"})
conf["plugin"] = {"llmProvider": "openai", "llmModel": "sandbox", "openAISecretKey": "not-a-key",
                  "host": sys.argv[3] if len(sys.argv) > 3 else "http://sandbox:8600/"}
yaml.safe_dump(conf, open(sys.argv[2], "w"), sort_keys=False, width=1000)
