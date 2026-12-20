"""Runs a visitor's commands in a throwaway container and returns what they print.

Beelzebub sends any SSH command without a fixed reply here, as if this were an AI model
(the OpenAI chat format). Each visitor gets their own container: gVisor, no network, no
host files, small limits. If anything fails, Beelzebub falls back to "command not found".
"""
import hashlib, json, os, re, secrets, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IMAGE = os.environ.get("IMAGE", "honeypot-sandbox")
RUNTIME = os.environ.get("RUNTIME", "runsc")      # gVisor; there is no fallback on purpose
MAX_LIVE = int(os.environ.get("MAX_LIVE", "4"))   # visitors at once
IDLE = int(os.environ.get("IDLE", "120"))         # seconds without a command before a container is removed
LIFE = int(os.environ.get("LIFE", "900"))         # longest a container may exist
SECONDS = int(os.environ.get("SECONDS", "5"))     # longest one command may run
MAX_OUTPUT, MAX_COMMAND, MAX_REQUEST = 16_000, 60_000, 4_000_000
LABEL = os.environ.get("LABEL", "honeypot-sandbox")

# Remembers the folder, variables and functions between commands
WRAP = ("c=$1; shift; [ -f /run/.s ] && . /run/.s; "
        "trap '{ printf \"cd %q\\n\" \"$PWD\"; export -p; declare -f; } >/run/.s' EXIT; eval \"$c\"")


def docker(*args, seconds=30):
    return subprocess.run(["docker", *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=seconds)


def start():
    name = f"hps-{secrets.token_hex(6)}"
    made = docker("run", "-d", "--rm", "--name", name, "--label", LABEL, "--runtime", RUNTIME, "--network", "none",
                  "--hostname", "ubuntu", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
                  "--cap-add", "FOWNER", "--security-opt", "no-new-privileges", "--memory", "128m", "--memory-swap", "128m",
                  "--cpus", "0.5", "--pids-limit", "128", "--ulimit", "nofile=256:256", "--ulimit", "nproc=64:64",
                  "--ulimit", "fsize=33554432:33554432", "--log-driver", "none", "-e", "HOME=/root", "-e", "TERM=xterm",
                  "-e", "LANG=C.UTF-8", IMAGE, "sh", "-c", f"rm -f /.dockerenv; exec sleep {LIFE}")
    if made.returncode:
        raise RuntimeError(made.stderr.strip()[:300])
    return name


class Session:
    def __init__(self, name):
        self.name, self.mark, self.busy = name, None, False
        self.born = self.used = time.monotonic()


class Pool:
    def __init__(self):
        self.lock, self.sessions, self.spare = threading.Lock(), [], None
        self.slots = threading.BoundedSemaphore(MAX_LIVE)
        self.room = threading.BoundedSemaphore(MAX_LIVE + 1)  # every container that exists, including the spare
        old = docker("ps", "-aq", "--filter", f"label={LABEL}").stdout.split()
        if old:
            docker("rm", "-f", *old)
        threading.Thread(target=self.tidy, daemon=True).start()

    def tidy(self):
        """Keeps one container ready, and removes old ones."""
        while True:
            now = time.monotonic()
            with self.lock:
                old = [s for s in self.sessions if not s.busy and (now - s.used > IDLE or now - s.born > LIFE - 30)]
                self.sessions = [s for s in self.sessions if s not in old]
                if self.spare and now - self.spare.born > LIFE / 2:
                    old.append(self.spare)
                    self.spare = None
                need = self.spare is None
            for session in old:
                self.remove(session)
            pause = 0.1
            if need and self.room.acquire(blocking=False):
                try:
                    fresh = Session(start())
                    with self.lock:
                        self.spare = fresh
                except Exception as error:
                    self.room.release()
                    print("Could not start a sandbox:", error, flush=True)
                    pause = 5
            time.sleep(pause)

    def remove(self, session):
        """Frees the room only once the container is really gone."""
        while True:
            try:
                docker("rm", "-f", session.name)
                if not docker("ps", "-aq", "--filter", f"name={session.name}").stdout.strip():
                    return self.room.release()
            except subprocess.TimeoutExpired:
                print("Slow to remove", session.name, flush=True)
            time.sleep(0.2)

    def take(self, marks):
        """The container this visitor used last, found by the commands they have sent so far, or a new one."""
        end = time.monotonic() + 8
        while time.monotonic() < end:
            evict = None
            with self.lock:
                for mark in reversed(marks):
                    found = next((s for s in self.sessions if s.mark == mark and not s.busy), None)
                    if found:
                        found.busy = True
                        return found
                if len(self.sessions) < MAX_LIVE and self.spare:
                    session, self.spare = self.spare, None
                    session.busy = True
                    self.sessions.append(session)
                    return session
                if len(self.sessions) >= MAX_LIVE:
                    evict = min((s for s in self.sessions if not s.busy), key=lambda s: s.used, default=None)
                    if evict:
                        self.sessions.remove(evict)
            if evict:
                self.remove(evict)
            else:
                time.sleep(0.05)  # tidy() is starting the next one
        raise RuntimeError("no sandbox became free")

    def run(self, history, command):
        marks, digest = [], hashlib.sha256()
        for text in [*history, command]:
            digest.update(hashlib.sha256(text.encode("utf-8", "replace")).digest())
            marks.append(digest.hexdigest())
        if not self.slots.acquire(timeout=8):
            raise RuntimeError("all sandboxes are busy")
        try:
            session = self.take(marks[:-1][-200:])
            output, healthy = "", False
            try:
                output, healthy = execute(session.name, command)
            finally:
                with self.lock:
                    session.mark, session.used, session.busy = marks[-1], time.monotonic(), False
                    if not healthy:
                        self.sessions.remove(session)
                if not healthy:
                    self.remove(session)
            return output
        finally:
            self.slots.release()


def execute(name, command):
    """Returns (output, whether the container is still fit to use)."""
    command = command.replace("\0", "")
    if len(command) > MAX_COMMAND:
        return "bash: Argument list too long", True
    process = subprocess.Popen(["docker", "exec", name, "timeout", "-k", "1", str(SECONDS), "bash", "-c", WRAP, "bash", command],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    late = threading.Event()
    timer = threading.Timer(SECONDS + 3, lambda: (late.set(), process.kill()))
    timer.start()
    try:
        raw = process.stdout.read(MAX_OUTPUT + 1)
    finally:
        timer.cancel()
        if process.poll() is None and len(raw) > MAX_OUTPUT:
            process.kill()
        process.stdout.close()
        code = process.wait()
    healthy = len(raw) <= MAX_OUTPUT and not late.is_set() and code not in (124, 125, 137)
    text = raw[:MAX_OUTPUT].decode("utf-8", "replace")
    if code == 125 or text.startswith(("Error response from daemon", "OCI runtime")):
        raise RuntimeError("sandbox stopped working")
    text = re.sub(r"^bash: line \d+: ", "bash: ", text, flags=re.M)
    return text.removesuffix("\n"), healthy  # Beelzebub adds the last line break


def parse(body):
    messages = json.loads(body)["messages"]
    if messages and messages[0].get("role") == "system":  # Beelzebub's own opening lines
        messages = messages[3:]
    sent = [str(m["content"]) for m in messages if m.get("role") == "user"]
    return sent[:-1], sent[-1]


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size <= MAX_REQUEST:
                raise ValueError("bad size")
            history, command = parse(self.rfile.read(size))
            text = pool.run(history, command)
            code, answer = 200, {"choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}
        except Exception as error:
            print("No answer:", type(error).__name__, str(error)[:200], flush=True)
            code, answer = 503, {"error": "unavailable"}
        data = json.dumps(answer).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    pool = Pool()
    print("Sandbox gateway ready", flush=True)
    ThreadingHTTPServer((os.environ.get("BIND", "0.0.0.0"), 8600), Handler).serve_forever()
