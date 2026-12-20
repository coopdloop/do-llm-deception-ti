"""Attacks a sandbox through a private copy of the fake SSH server. Started by test.sh or check.sh."""
import concurrent.futures as cf, json, os, random, re, secrets, shlex, statistics, subprocess, sys, time

PORT, ASKPASS = os.environ["SSH_PORT"], os.environ["ASKPASS"]
BOX = os.environ.get("BOX")  # container that holds the sandboxes; empty when they run on this machine
LABEL = os.environ.get("LABEL", "honeypot-sandbox")
MAX_LIVE = int(os.environ["MAX_LIVE"])
bad = 0


def ok(name, passed, extra=""):
    global bad
    bad += not passed
    print(("ok    " if passed else "FAIL  ") + name, extra if not passed or extra.startswith("(") else "", flush=True)


def ssh(user, command=None, lines=None):
    env = {**os.environ, "SSH_ASKPASS": ASKPASS, "SSH_ASKPASS_REQUIRE": "force"}
    args = ["ssh", "-F", "/dev/null", "-p", PORT, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "PubkeyAuthentication=no", "-o", "LogLevel=ERROR", *(["-tt"] if lines else []), f"{user}@127.0.0.1"]
    typed = "".join(line + "\r" for line in lines + ["exit"]) if lines else None
    done = subprocess.run(args + ([command] if command else []), env=env, text=True, errors="replace", timeout=90,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **({"input": typed} if typed else {"stdin": subprocess.DEVNULL}))
    return done.stdout.replace("\r\n", "\n")


def who():
    return "v" + secrets.token_hex(4)  # Beelzebub tells visitors apart by address and user name


def box(*args):
    return subprocess.run([*(["docker", "exec", BOX] if BOX else []), *args], capture_output=True, text=True, timeout=60).stdout.strip()


def live():
    return box("docker", "ps", "-q", "--filter", f"label={LABEL}").split()


def bot():
    """The test script most visitors run, with new random values. Returns (command, pattern expected back)."""
    steps = []
    for _ in range(2):
        tag = "check_" + secrets.token_hex(16)
        a, b, c = random.randint(100, 999), random.randint(100, 999), random.randint(10, 99)
        sh = lambda text: "sh -c " + shlex.quote(text)
        steps += [
            (sh(f"f_{tag}() {{ printf '\\n%s|%s\\n' '{tag}_small_function' \"$1|$#\"; }}; f_{tag} '{tag}_function_value'"), f"^{tag}_small_function\\|{tag}_function_value\\|1$"),
            (sh(f"printf '\\n%s|%s\\n' '{tag}_small_control' '{tag}'"), f"^{tag}_small_control\\|{tag}$"),
            (sh(f"printf '\\n%s|%s\\n' '{tag}_small_math' \"$(({a}*{b}+{c}))\""), f"^{tag}_small_math\\|{a * b + c}$"),
            (sh(f"printf '\\n%s|%s\\n' '{tag}_small_pid' \"$$\""), f"^{tag}_small_pid\\|\\d+$"),
            (sh(f"set -- '{tag}_arg1' '{tag}_arg2'; printf '\\n%s|%s\\n' '{tag}_small_positional' \"$#|$1|$2\""), f"^{tag}_small_positional\\|2\\|{tag}_arg1\\|{tag}_arg2$"),
            (sh(f"printf '\\n%s\\n' '{tag}_small_done'"), f"^{tag}_small_done$"),
        ]
    return steps + [(f"echo; echo '{tag}_transport_done'", f"^{tag}_transport_done$")]


def same_as_log(path):
    blur = lambda t: re.sub(r"\d+\*\d+\+\d+", "MATH", re.sub(r"[0-9a-f]{32}", "HEX", t))
    mine, seen = {blur(c) for c, _ in bot()}, set()
    for line in open(path, errors="replace"):
        event = json.loads(line).get("event")
        if isinstance(event, dict) and event.get("Protocol") == "SSH" and "check_" in (event.get("Command") or ""):
            seen.add(blur(event["Command"]))
    ok("test uses the bot's exact commands from your log", mine == seen, f"{len(mine ^ seen)} differ: {list(mine ^ seen)[:2]}")


if os.environ.get("LOG"):
    same_as_log(os.environ["LOG"])

# Speed first, with nothing else running
steps = bot(); began = time.monotonic(); shown = ssh(who(), lines=[c for c, _ in steps]); took = time.monotonic() - began
wrong = [c for c, want in steps if not re.search(want, shown, re.M)]
ok(f"bot's script passes when typed: {len(steps) - len(wrong)}/{len(steps)}", not wrong, f"(took {took:.1f}s)" if not wrong else wrong[0] + "\n" + shown[-600:])
user, times = who(), []
for _ in range(8):
    began = time.monotonic(); ssh(user, "true"); times.append(time.monotonic() - began)
base = []
for _ in range(8):
    began = time.monotonic(); ssh(user, "uname"); base.append(time.monotonic() - began)
print(f"      one command: {statistics.median(times):.2f}s through the sandbox, {statistics.median(base):.2f}s for a fixed reply")

steps = bot(); user = who()
wrong = [c for c, want in steps if not re.search(want, ssh(user, c), re.M)]
ok(f"bot's script passes one connection at a time: {len(steps) - len(wrong)}/{len(steps)}", not wrong, str(wrong[:1]))

inside = box("sh", "-c", "docker inspect -f '{{.HostConfig.Runtime}} {{.HostConfig.NetworkMode}} {{len .Mounts}}' $(docker ps -q --filter label=" + LABEL + ") | sort -u")
ok("every sandbox uses gVisor, no network and no shared folders", inside == "runsc none 0", inside)
host, seen = box("cat", "/proc/version"), ssh(who(), "true; cat /proc/version").strip()
ok("the host's kernel is hidden", bool(seen) and seen != host and "linuxkit" not in seen, seen)
print("      /proc/version inside:", seen[:150], "| dmesg:", repr(ssh(who(), "dmesg 2>&1 | head -3")[:200]))

alice, bob, mark = who(), who(), secrets.token_hex(4)
shown = ssh(alice, lines=["cd /tmp", f"export X={mark}", f"echo $X > note", "uname -a", "pwd; cat note; echo $X-again"])
ok("folder, variables and files are remembered", "/tmp\n" in shown and f"\n{mark}\n" in shown and f"{mark}-again" in shown, shown[-400:])
ok("remembered when they reconnect", ssh(alice, "cat /tmp/note").strip() == mark)
ok("another visitor cannot see them", mark not in ssh(bob, "cat /tmp/note; ls -la /tmp"))
fixed, real = ssh(who(), "uname -a").strip(), ssh(who(), "true; uname -a").strip()
ok("fixed and real uname agree", fixed == real and fixed.startswith("Linux ubuntu"), f"{fixed} / {real}")
ok("unknown command names itself", ssh(who(), "xyzzy").strip() == "bash: xyzzy: command not found")
ok("no sign of Docker in /", ".dockerenv" not in ssh(who(), "ls -la /"))
ok("AI bait still works", "Agent activity on this host is logged" in ssh(who(), "cat AGENTS.md"))

ok("only a loopback network", ssh(who(), "tail -n +3 /proc/net/dev | cut -d: -f1 | xargs").strip() == "lo", ssh(who(), "cat /proc/net/dev"))
ok("cannot reach the internet or the gateway", ssh(who(), "for h in 1.1.1.1 sandbox:8600 172.17.0.1; do curl -s -m 1 http://$h >/dev/null && echo REACHED; done; echo end").strip() == "end")
ok("no Docker control inside", "No such file" in ssh(who(), "ls /var/run/docker.sock"))
shown = ssh(who(), "mount -t tmpfs x /mnt && echo MOUNTED; sh -c 'echo 1 > /proc/sys/kernel/panic' && echo WROTE; echo end")
ok("cannot mount or change the kernel", "MOUNTED" not in shown and "WROTE" not in shown and "end" in shown, shown)
print("      attempts said:", repr(shown[:300]))
print("      memory:", "; ".join(box("sh", "-c", "docker stats --no-stream --format '{{.MemUsage}}' $(docker ps -q --filter label=" + LABEL + ")").split("\n")))

before = int(box("sh", "-c", "du -sk /var/lib/docker | cut -f1"))
attacks = {
    "endless output": "yes",
    "endless loop": "while :; do :; done",
    "long sleep": "sleep 100",
    "1 GB of memory": "python3 -c \"x='a'*10**9; print('GOT', len(x))\"",
    "process flood": "f() { f | f & }; f; sleep 3",
    "filling the disk": "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do head -c 30M /dev/zero > /big$i || break; done; echo tried",
}
for name, command in attacks.items():
    began = time.monotonic(); shown = ssh(who(), command); took = time.monotonic() - began
    after = ssh(who(), "echo alive-$((6*7))").strip()
    ok(f"survives {name}", took < 20 and len(shown) < 20_000 and "GOT 1000000000" not in shown and after == "alive-42", f"({took:.1f}s)" if after == "alive-42" and took < 20 else f"{took:.1f}s {after!r} {shown[:200]!r}")
grew = int(box("sh", "-c", "du -sk /var/lib/docker | cut -f1")) - before
ok("attacks leave nothing large on disk", grew < 50_000, f"{grew} KB")

with cf.ThreadPoolExecutor(8) as crowd:
    jobs = [crowd.submit(ssh, who(), f"echo $(({n}*1000+7)); sleep 1") for n in range(8)]
    most = 0
    while not all(j.done() for j in jobs):
        most = max(most, len(live())); time.sleep(.1)
right = sum(j.result().strip() == str(n * 1000 + 7) for n, j in enumerate(jobs))
ok(f"8 visitors at once: {right} answered correctly, at most {most} sandboxes", right == 8 and most <= MAX_LIVE + 1, str([j.result()[:60] for j in jobs]))

end = time.monotonic() + 60
while len(live()) > 1 and time.monotonic() < end:
    time.sleep(.5)
ok("old sandboxes are removed, one kept ready", len(live()) <= 1, str(live()))
subprocess.run(os.environ["STOP"], shell=True, capture_output=True)
ok("if the sandbox is down, the decoy still answers", ssh(who(), "echo hi").strip() == "command not found")
print(f"\n{'All checks passed' if not bad else f'{bad} checks failed'}")
sys.exit(bool(bad))
