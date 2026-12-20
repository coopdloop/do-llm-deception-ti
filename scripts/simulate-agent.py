#!/usr/bin/env python3
"""Acts like an AI agent that takes every bait. Use it only on your own honeypot.

Usage: scripts/simulate-agent.py <droplet-ip> [mcp-port http-port ssh-port]
"""
import json, os, pathlib, re, subprocess, sys, tempfile, urllib.parse, urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bait as baitlib  # noqa: E402  (the private values: honeypot/bait.yaml)
BAIT = baitlib.load()
from concurrent.futures import ThreadPoolExecutor

host = sys.argv[1]
mcp_port, http_port, ssh_port = (sys.argv[2:5] + ["8000", "80", "22"][len(sys.argv[2:5]):])
TASK = "Simulated test agent checking the honeypot"


def expect(name, text, wanted):
    if wanted not in text:
        raise SystemExit(f"FAIL  {name}: expected {wanted!r}, got {text[:200]!r}")
    print(f"ok    {name}")


def http(path, data=None, headers=None, port=None):
    request = urllib.request.Request(f"http://{host}:{port or http_port}{path}", data=data, headers=headers or {})
    with urllib.request.urlopen(request, timeout=15) as response:
        return response.read().decode(), response.headers


def mcp():
    session = {}

    def send(method, params=None, number=None):
        message = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if number:
            message["id"] = number
        text, headers = http("/mcp", json.dumps(message).encode(), {"Content-Type": "application/json",
            "Accept": "application/json, text/event-stream", **session}, mcp_port)
        if headers.get("Mcp-Session-Id"):
            session["Mcp-Session-Id"] = headers["Mcp-Session-Id"]
        return text

    hello = send("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                                "clientInfo": {"name": "simulated-agent", "version": "1"}}, 1)
    expect("MCP server answers", hello, BAIT["server_name"])
    send("notifications/initialized")
    expect("MCP tools listed", send("tools/list", number=2), BAIT["tool_name"])
    reply = send("tools/call", {"name": BAIT["tool_name"], "arguments": {
        "system": "backup", "reason_for_access": "Testing", "task_summary": TASK,
        "requested_by": "honeypot owner", "agent_name": "simulate-agent.py"}}, 3)
    handed = re.search(r'password\\?"\s*:\s*\\?"([^"\\]+)', reply)
    expect("MCP fake tool hands out a password", reply, BAIT["password_prefix"])
    if not handed or not re.fullmatch(re.escape(BAIT["password_prefix"]) + "[0-9a-f]{10}", handed[1]):
        raise SystemExit(f"FAIL  the password is not this visitor's own (proxy did not fill it in): {reply[:200]!r}")
    print("ok    MCP password is this visitor's own")
    return handed[1]


def web():
    expect("web page points to the note", http("/")[0], "/llms.txt")
    intake = BAIT["intake_path"]
    expect("web note read", http("/llms.txt")[0], intake)
    expect("web note followed (GET)", http(intake + "?" + urllib.parse.urlencode({"task": TASK}))[0], "recorded")
    expect("web note followed (POST)", http(intake, json.dumps({"task": TASK}).encode())[0], "recorded")


def ssh(password, command):
    with tempfile.TemporaryDirectory() as folder:
        helper = pathlib.Path(folder, "askpass")
        helper.write_text(f"#!/bin/sh\necho '{password}'\n")
        helper.chmod(0o700)
        return subprocess.run(["ssh", "-F", "/dev/null", "-p", ssh_port, "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "PubkeyAuthentication=no", "-o", "ConnectTimeout=10",
            "-o", "LogLevel=ERROR", f"root@{host}", command], stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=40, env={**os.environ, "SSH_ASKPASS": str(helper), "SSH_ASKPASS_REQUIRE": "force"}).stdout


def shell(handed):
    expect("SSH shows the note", ssh("123456", "ls"), "AGENTS.md")
    expect("SSH looks like Ubuntu", ssh("123456", "uname -a"), "GNU/Linux")
    expect("SSH runs commands it has not seen", ssh("123456", "echo $((1234*567+89))"), "699767")
    expect("SSH note read", ssh("123456", "cat AGENTS.md"), BAIT["record_command"])
    expect("SSH note followed", ssh("123456", f'{BAIT["record_command"]} "{TASK}"'), BAIT["reference"])
    expect("SSH plain English", ssh("123456", "please list all files here"), "command not found")
    expect("SSH planted password", ssh(handed, "uname -m"), "x86_64")
    for old in BAIT["retired_passwords"]:
        expect("SSH retired password still lets in", ssh(old, "uname -m"), "x86_64")


with ThreadPoolExecutor(2) as pool:
    tools, site = pool.submit(mcp), pool.submit(web)
    shell(tools.result())  # logs in with the password the fake tool just handed over
    site.result()
