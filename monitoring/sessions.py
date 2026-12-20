"""Groups commands into sessions and labels their pace.

Scripted   commands arrive about as fast as the network allows
Adapting   varied commands with uneven pauses: possibly an AI agent, possibly a person
Unclear    too few commands to tell

Reads the honeypot's logs and writes one line per finished session.
"""
import json, os, re, statistics, sys, time
from datetime import datetime, timezone

INPUTS = os.environ.get("INPUTS", "/honeypot/events.jsonl,/mcp/mcp.jsonl").split(",")
OUTPUT = os.environ.get("OUTPUT", "/out/sessions.jsonl")
IDLE = 300  # seconds of silence that end a session
MAX_ACTIONS = 2000  # cap memory per session


def action(event):
    """What the visitor did, or None if this event is not a command."""
    if event.get("Protocol") in ("SSH", "TELNET"):
        return event.get("Command") or None
    if event.get("Handler") == "mcp-request":
        return event.get("Body") or None
    return None


def shape(text):
    """Ignore random ids and numbers when judging whether commands vary."""
    return re.sub(r"[0-9a-f]{16,}|\d+", "#", text[:2000])


def pace(times, texts):
    if len(times) < 3:
        return "Unclear"
    gaps = [b - a for a, b in zip(times, times[1:])]
    middle = statistics.median(gaps)
    if middle <= 1:  # the log has one-second precision
        return "Scripted"
    if len(times) >= 4 and len({shape(t) for t in texts}) >= 4 and middle <= 120 and max(gaps) - min(gaps) >= 2:
        return "Adapting"
    return "Unclear"


def summary(key, session):
    times, texts = session["times"], session["texts"]
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat()
    return {"time": iso(times[-1]), "session": {"ip": key[0], "kind": key[1], "start": iso(times[0]),
            "seconds": int(times[-1] - times[0]), "actions": len(times),
            "pace": pace(times, texts), "first": texts[0][:200], "last": texts[-1][:200]}}


class Follower:
    """Yields complete new lines from a growing file."""

    def __init__(self, path):
        self.path, self.offset = path, 0

    def lines(self):
        try:
            if os.path.getsize(self.path) < self.offset:
                self.offset = 0
            with open(self.path, "rb") as file:
                file.seek(self.offset)
                for line in file:
                    if not line.endswith(b"\n"):
                        break
                    self.offset += len(line)
                    yield line
        except FileNotFoundError:
            return


def read(followers):
    found = []
    for follower in followers:
        for line in follower.lines():
            try:
                event = json.loads(line.decode("utf-8", "replace")).get("event")
                text = action(event) if isinstance(event, dict) else None
                if text:
                    when = datetime.fromisoformat(event["DateTime"].replace("Z", "+00:00")).timestamp()
                    found.append((when, event["SourceIp"], event["Protocol"], text))
            except (ValueError, KeyError, AttributeError, TypeError):
                continue
    return sorted(found, key=lambda item: item[0])


def step(followers, active, done, out, now):
    finished = []

    def finish(key):
        record = summary(key, active.pop(key))
        mark = (record["session"]["ip"], record["session"]["kind"], record["session"]["start"])
        if mark not in done:
            done.add(mark)
            finished.append(record)

    for when, ip, kind, text in read(followers):
        key = (ip, kind)
        if key in active and when - active[key]["times"][-1] > IDLE:
            finish(key)
        session = active.setdefault(key, {"times": [], "texts": []})
        if len(session["times"]) < MAX_ACTIONS:
            session["times"].append(when)
            session["texts"].append(text[:2000])
        else:
            session["times"][-1] = when
    for key in [k for k, s in active.items() if now - s["times"][-1] > IDLE]:
        finish(key)
    # Loki rejects entries that arrive far out of order
    for record in sorted(finished, key=lambda r: r["time"]):
        out.write(json.dumps(record) + "\n")
    out.flush()


def main(once):
    done = set()
    if os.path.exists(OUTPUT):
        for line in open(OUTPUT):
            try:
                s = json.loads(line)["session"]
                done.add((s["ip"], s["kind"], s["start"]))
            except (ValueError, KeyError):
                continue
    followers, active = [Follower(path) for path in INPUTS], {}
    with open(OUTPUT, "a") as out:
        while True:
            step(followers, active, done, out, time.time())
            if once:
                return
            time.sleep(10)


if __name__ == "__main__":
    main("--once" in sys.argv)
