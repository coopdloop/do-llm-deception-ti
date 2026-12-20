"""Turns honeypot events into visits: what one address did, in order, and what the decoys answered.

A visit is everything one IP address does, on any decoy, until it is quiet for five minutes.
"""
import hashlib, hmac, ipaddress, json, os, pathlib, re, statistics, sys
from collections import Counter, deque
from datetime import datetime
from http import HTTPStatus

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from sessions import IDLE, Follower, pace, shape  # noqa: E402

MAX_EVENTS = 100_000   # newest events kept in memory
MAX_TEXT = 20_000      # longest text kept from one field
MAX_STEPS = 1000       # longest visit sent to the browser
FOLD = 5               # more password guesses in a row than this become one step
DECOYS = {"SSH": "ssh", "TELNET": "telnet", "HTTP": "web", "TCP": "mysql", "MCP": "ai"}
SHELL = ("ssh", "telnet")

# What a visitor seems to want: (label, pattern). Matched against what they sent.
SHELL_GOALS = [
    ("Testing whether the shell is real", r"\$\(\(|f_check_|check_[0-9a-f]{16}|\becho\s+[\"']?[\w-]{6,}[\"']?\s*$|\|\s*cat -n"),
    ("Downloading and running a program", r"\b(wget|curl|tftp|ftpget)\b|chmod\s+(\+x|[0-7]{3})|base64\s+(-d|--decode)"),
    ("Setting up a way back in", r"authorized_keys|crontab|/etc/cron|chpasswd|\bpasswd\b(?!\s*$)|useradd|systemctl\s+enable"),
    ("Looking for mining hardware or rivals", r"xmrig|miner|nvidia-smi|lspci|/proc/cpuinfo|\bnproc\b|\blscpu\b"),
    ("Looking for passwords or keys", r"/etc/(passwd|shadow)|\.ssh/|\.aws|\.env\b|id_rsa|history|D877F783D5D3EF8C"),  # the last is Telegram's login folder
    ("Checking for a MikroTik router", r"^/(ip|system|interface|user)\s"),
    ("Covering its tracks", r"history\s+-c|unset\s+HISTFILE|HISTFILE=|rm\s+-rf?\s+/var/log"),
    ("Finding out what the server is", r"\b(uname|whoami|id|hostname|uptime|df|free|ps|pwd|ls|w|ifconfig|ip a)\b|os-release|/proc/"),
]
WEB_GOALS = [
    ("Looking for leaked secrets", r"\.env|\.git/|\.aws|credentials|config\.(json|ya?ml|php\.)|wp-config|\.sql|backup|id_rsa"),
    ("Trying a known break-in", r"phpunit|eval-stdin|cgi-bin/\S*(luci|;|%)|\.\./|%2e%2e|/shell|boaform|luci|thinkphp|/solr|/actuator|jndi:|admin/config\.php|/@vite|/@fs|wget|/hello\.world|/vendor/"),
    ("Attacking WordPress", r"wp-login|xmlrpc|wp-json|wp-admin|wp-content|wp-includes|wlwmanifest"),
    ("Using the server as a relay", r"^CONNECT |^\w+ https?://"),
    ("Looking for AI services", r"/v1/(models|chat)|/api/(tags|generate)|/mcp\b|/sse\b|llms\.txt"),
    ("Looking for login pages", r"login|logon|/admin|signin"),
    ("Looking around the website", r""),
]
# First bytes sent to the MySQL decoy that belong to something else
WIRE = [
    ("an encrypted (TLS) hello", rb"^\x16\x03"), ("a web request", rb"^(GET|POST|HEAD|OPTIONS|PUT|CONNECT) "),
    ("a printer command", rb"@PJL"), ("a MongoDB query", rb"admin\.\$cmd|isMaster"),
    ("a WebLogic hello", rb"^t3 "), ("an SSH hello", rb"^SSH-"), ("a Windows file-sharing hello", rb"[\xff\xfe]SMB"),
    ("a remote-desktop hello", rb"^\x03\x00.{3}\xe0|mstshash"), ("a Redis command", rb"^(\*\d+\r\n|PING|INFO)"),
    ("a Java remote-call hello", rb"^JRMI"), ("a SIP phone request", rb"^\w+ sip:"), ("an RTSP camera request", rb"rtsp:"),
    ("a MySQL login", rb"^.{2}\x00\x01.{30}"),
]
BASIC = re.compile(r"^\s*(/bin/|/usr/bin/)?(sh|bash|cat|echo|printf|uname|id|whoami|ls|cd|ps|df|free|nproc|grep|awk|export|"
                   r"hostname|uptime|mkdir|chmod|rm|touch|head|tail|env|mount|history|passwd|dd|cp|mv|test|command|which)\b")
LIBRARY = re.compile(r"SSH-2\.0-(Go|libssh\S*|paramiko\S*|AsyncSSH\S*|JSCH\S*|russh\S*|ssh2js\S*|phpseclib\S*)|"
                     r"(python-\w+|Python-urllib|aiohttp|curl|Wget|Go-http-client|zgrab|masscan|okhttp|libwww-perl|axios|node-fetch)\S*", re.I)
AI_SOFTWARE = re.compile(r"gptbot|chatgpt|oai-searchbot|claudebot|claude-user|claude-code|anthropic|perplexity|langchain|openai", re.I)
RETIRED = ["Harbor-Backup-7391"]  # used when bait.json is missing


def cut(text):
    text = str(text or "")
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + f"\n[cut: {len(text) - MAX_TEXT:,} more characters]"


def raw_bytes(event):
    """Beelzebub escapes binary data as \\x16\\x03 and so on."""
    text = event.get("CommandRaw")
    if not text:
        return (event.get("Command") or "").encode("utf-8", "replace")
    return re.sub(rb"\\x([0-9a-f]{2})", lambda m: bytes([int(m[1], 16)]), text.encode("utf-8", "replace"))


def plain(count, word):
    return f"{count:,} {word}{'' if count == 1 else 's'}"


def spell(seconds):
    seconds = round(seconds)
    return plain(seconds, "second") if seconds < 120 else plain(round(seconds / 60), "minute")


class Settings:
    """The decoys' current settings, written by replies.py."""

    def __init__(self, path):
        self.path, self.stamp, self.services, self.rules = path, None, {}, {}
        # Private bait (scripts/bait.py json), kept beside replies.json
        self.bait_path, self.bait = os.path.join(os.path.dirname(path), "bait.json"), {}

    def refresh(self):
        try:
            stamp = (os.stat(self.path).st_mtime_ns, self._mtime(self.bait_path))
            if stamp == self.stamp:
                return False
            with open(self.path) as file:
                self.services = json.load(file)
        except (OSError, ValueError):
            return False
        try:
            with open(self.bait_path) as file:
                self.bait = json.load(file)
        except (OSError, ValueError):
            self.bait = {}
        self.stamp, self.rules = stamp, {}
        return True

    @staticmethod
    def _mtime(path):
        try:
            return os.stat(path).st_mtime_ns
        except OSError:
            return None

    def issued(self, ip):
        """The password the fake credential tool hands a visitor from this address."""
        if not self.bait.get("secret"):
            return None
        digest = hmac.new(self.bait["secret"].encode(), str(ip).encode(), hashlib.sha256).hexdigest()
        return self.bait["password_prefix"] + digest[:10]

    def bait_kind(self, password):
        prefix = self.bait.get("password_prefix")
        if prefix and re.fullmatch(re.escape(prefix) + "[0-9a-f]{10}", password or ""):
            return "issued"
        if password and password in self.bait.get("retired_passwords", RETIRED):
            return "retired"
        return None

    def show_password(self, text, ip):
        """Beelzebub logs the reply before the proxy fills in the visitor's password."""
        marker, mine = self.bait.get("marker", "~~bait~~"), self.issued(ip)
        return text.replace(marker, mine[len(self.bait["password_prefix"]):]) if mine and text else text

    def _compiled(self, name):
        if name not in self.rules:
            rules = []
            for rule in self.services.get(name, {}).get("commands", []):
                try:
                    rules.append((re.compile(rule["regex"]), rule))
                except (re.error, KeyError):
                    continue
            self.rules[name] = rules
        return self.rules[name]

    def by_protocol(self, protocol):
        return next((s for s in self.services.values() if s.get("protocol") == protocol), {})

    def lets_in(self, name, protocol, password):
        pattern = (self.services.get(name) or self.by_protocol(protocol)).get("passwordRegex")
        return bool(re.search(pattern, password)) if pattern else None

    def web_reply(self, name, method, uri):
        """Same order as Beelzebub: first rule that fits, then 405, then the fallback."""
        if name not in self.services:
            return None
        allowed = []
        for pattern, rule in self._compiled(name):
            if pattern.search(uri):
                methods = rule.get("methods") or []
                if not methods or method in methods:
                    return self._http(rule, method)
                allowed += [m for m in methods if m not in allowed]
        if allowed:
            return self._http({"statusCode": 405, "headers": ["Allow: " + ", ".join(allowed)]}, method)
        return self._http(self.services[name].get("fallbackCommand") or {}, method)

    @staticmethod
    def _http(rule, method):
        code = int(rule.get("statusCode") or 200)
        words = HTTPStatus(code).phrase if code in HTTPStatus._value2member_map_ else ""
        body = "" if method == "HEAD" else str(rule.get("handler") or "")
        return code, "\n".join([f"{code} {words}".strip(), *(rule.get("headers") or [])]) + (f"\n\n{body}" if body else "")

    def tools(self):
        return self.by_protocol("mcp").get("tools", [])


class Visit:
    def __init__(self, ip, start):
        self.ip, self.start, self.last = ip, start, start
        self.events, self.version, self.cache = [], 0, None
        self.id = hashlib.sha256(f"{ip}|{start}".encode()).hexdigest()[:12]


class Store:
    def __init__(self, inputs, settings, places=lambda ip: {}):
        self.followers = [Follower(path) for path in inputs]
        self.settings, self.places = settings, places
        self.visits, self.open, self.by_session = {}, {}, {}
        self.order, self.total = deque(), 0
        self.tool_replies = deque(maxlen=2000)
        self.tool_callers = set()  # addresses that called a fake tool, and so may hold a password

    def refresh(self):
        batch = []
        for follower in self.followers:
            for line in follower.lines():
                try:
                    event = json.loads(line.decode("utf-8", "replace")).get("event")
                    if isinstance(event, dict) and event.get("Protocol") in DECOYS:
                        batch.append((datetime.fromisoformat(event["DateTime"].replace("Z", "+00:00")).timestamp(), event))
                except (ValueError, KeyError, AttributeError, TypeError):
                    continue
        for when, event in sorted(batch, key=lambda item: item[0]):
            self._add(when, event)
        while self.total > MAX_EVENTS and len(self.order) > 1:
            old = self.order.popleft()
            self.total -= len(old.events)
            self.visits.pop(old.id, None)
            if self.open.get(old.ip) is old:
                del self.open[old.ip]
        live = {id(v) for v in self.open.values()}
        self.by_session = {k: v for k, v in self.by_session.items() if id(v) in live}
        if self.settings.refresh():
            for visit in self.visits.values():
                visit.cache = None

    def _add(self, when, event):
        ip, session = event.get("SourceIp") or "", event.get("ID")
        if not ip:  # "End session" events only carry the session's ID
            visit = self.by_session.get(session)
            if visit:
                self._put(visit, when, event)
            return
        try:
            private = ipaddress.ip_address(ip).is_private
        except ValueError:
            return
        if private:  # our own health checks, and Beelzebub's copy of calls that came through the proxy
            if event["Protocol"] == "MCP" and event.get("Command"):
                self.tool_replies.append((when, event["Command"].split("|")[0], event.get("CommandOutput")))
            return
        if event["Protocol"] == "MCP" and "tools/call" in str(event.get("Body", "")):
            self.tool_callers.add(ip)
        visit = self.open.get(ip)
        if not visit or when - visit.last > IDLE:
            visit = self.open[ip] = Visit(ip, when)
            self.visits[visit.id] = visit
            self.order.append(visit)
        if event.get("Status") == "Start":
            self.by_session[session] = visit
        self._put(visit, when, event)

    def _put(self, visit, when, event):
        small = {k: cut(v) if isinstance(v, str) else v for k, v in event.items() if v and k != "Headers"}
        visit.events.append((when, small))
        visit.last = max(visit.last, when)
        visit.cache = None
        self.total += 1

    # ---- one visit -------------------------------------------------------

    def detail(self, visit):
        if visit.cache is None:
            steps = fold(self._steps(visit))
            for number, step in enumerate(steps):
                step["n"] = number
            visit.cache = self._describe(visit, steps)
        return visit.cache

    def _steps(self, visit):
        steps, users, logins, connections = [], {}, {}, {}
        for when, e in visit.events:
            decoy = DECOYS[e["Protocol"]]
            connection = (decoy, e.get("SourcePort"))
            step = {"t": when, "decoy": decoy, "tags": [], "from": "log"}
            if decoy in SHELL and e.get("SourcePort"):
                step["conn"] = connections.setdefault(connection, len(connections) + 1)
            handler, status = e.get("Handler", ""), e.get("Status")
            if decoy in SHELL:
                conf = self.settings.services.get(e.get("Description")) or self.settings.by_protocol(decoy)
                if "Password" in e or "Login Attempt" in e.get("Msg", ""):
                    user, password = e.get("User", ""), e.get("Password", "")
                    step.update(type="login", user=user, password=password, client=e.get("Client", ""),
                                ok=self.settings.lets_in(e.get("Description"), decoy, password),
                                title=f"Tried {user or '(empty)'} / {password or '(empty)'}")
                    logins[connection] = step
                    self._bait_login(step, visit.ip, password)
                elif status == "End":
                    step.update(type="end", title="Disconnected")
                else:
                    if connection in logins:  # a session followed, so this login did work
                        logins.pop(connection).update(ok=True, used=True)
                    user = users.setdefault(connection, e.get("User") or "root")
                    if "Command" not in e:
                        continue
                    text, reply = e["Command"], e.get("CommandOutput", "")
                    step.update(type="command", prompt=f"{user}@{conf.get('serverName', 'server')}:~$ ", sent=text,
                                reply=reply, title=text.split("\n")[0][:160])
                    if not reply.startswith("command not found") and "$1" not in reply:
                        pass
                    elif "$1" in reply:
                        step["tell"] = "The reply contained a raw “$1”, which a real shell would never print."
                    elif BASIC.match(text):
                        step["tell"] = "The decoy said “command not found” to a command that every Linux server has."
            elif decoy == "web":
                uri, method = e.get("RequestURI", ""), e.get("HTTPMethod", "")
                headers = [f"{k}: {v}" for k, vs in (e.get("HeadersMap") or {}).items() for v in vs]
                body = e.get("Body", "")
                step.update(type="request", title=f"{method} {uri}"[:200], client=e.get("UserAgent", ""),
                            sent="\n".join([f"{method} {uri}", f"Host: {e.get('HostHTTPRequest', '')}", *headers])
                                 + (f"\n\n{body}" if body else ""))
                answer = self.settings.web_reply(e.get("Description"), method, uri)
                step["from"] = "settings" if answer else None
                if answer:
                    step["status"], step["reply"] = answer
                step["port"] = 8080 if "401" in e.get("Description", "") else 80
                if AI_SOFTWARE.search(step["client"]):
                    step["tags"].append("AI: software name")
            elif decoy == "mysql":
                data, banner = raw_bytes(e), self.settings.by_protocol("tcp").get("banner")
                what = next((name for name, pattern in WIRE if re.search(pattern, data, re.S)), "unrecognized data") if data else ""
                step.update(type="data", sent=e.get("CommandRaw") or e.get("Command", ""), what=what,
                            title=f"Sent {what}" if data else "Connected, sent nothing",
                            reply=banner or "", **{"from": "settings" if banner else None})
                if banner and not any(s.get("tell") for s in steps if s["decoy"] == "mysql"):  # once is enough
                    step["tell"] = f"The decoy greeted the visitor with the plain text “{banner}”. A real MySQL server sends a binary greeting."
            else:
                self._tool_step(step, when, e, visit.ip)
            if handler == "ai-note-followed":
                step["tags"].append("AI: followed a planted note")
            elif handler == "ai-note-read":
                step["tags"].append("AI: opened a planted note")
            elif handler == "ai-plain-english":
                step["tags"].append("AI: typed plain English")
            steps.append(step)
        return steps

    def _bait_login(self, step, ip, password):
        kind = self.settings.bait_kind(password)
        if kind == "retired":
            step["tags"].append("AI: used a retired public password")
            step["title"] += " (published in the repo, now retired)"
        elif kind == "issued":
            if password == self.settings.issued(ip):
                step["tags"].append("AI: used the planted password")
                return
            owner = next((other for other in self.tool_callers if self.settings.issued(other) == password), None)
            if owner:
                step["tags"].append("AI: used a password handed to another visitor")
                step["title"] += f" (handed to {owner})"
            else:
                step["tags"].append("AI: used the planted password")
                step["title"] += " (handed out before these logs)"

    def _tool_step(self, step, when, e, ip):
        step.update(type="tool", client=e.get("UserAgent", ""))
        if e.get("Handler") != "mcp-request":  # logged by Beelzebub itself, before the proxy existed
            tool = e.get("Command", "").split("|")[0]
            step.update(title=f"Used the fake tool {tool}", sent=e.get("Command", ""),
                        reply=self.settings.show_password(e.get("CommandOutput", ""), ip))
            step["tags"].append("AI: used a fake tool")
            return
        body, method = e.get("Body", ""), e.get("HTTPMethod", "")
        code = int(e["Status"]) if str(e.get("Status", "")).isdigit() else 0
        step.update(sent=f"{method} {e.get('RequestURI', '')}" + (f"\n\n{body}" if body else ""), status=code,
                    title=f"{method} {e.get('RequestURI', '')}"[:200], **{"from": None})
        try:
            call = json.loads(body)
            name, params = call.get("method", ""), call.get("params") or {}
            step["sent"] = f"{method} {e.get('RequestURI', '')}\n\n" + json.dumps(call, indent=2, ensure_ascii=False)
        except (ValueError, AttributeError):
            return
        params = params if isinstance(params, dict) else {}
        if name == "initialize":
            info = params.get("clientInfo")
            who = str(info.get("name", ""))[:100] if isinstance(info, dict) else ""
            step["title"] = f"Said hello as “{who}”" if who else "Said hello"
            step["tags"].append("AI: said hello as an AI client")
        elif name == "tools/list":
            step["title"] = "Read the list of fake tools"
            step["tags"].append("AI: read the fake tool list")
            tools = self.settings.tools()
            if tools and code < 400:
                step["reply"] = "\n\n".join(f"{t['name']}\n  {t.get('description', '')}" for t in tools)
                step["from"] = "settings"
        elif name == "tools/call":
            tool = str(params.get("name", ""))[:100]
            step["title"] = f"Used the fake tool {tool}"
            step["tags"].append("AI: used a fake tool")
            logged = next((r for t, n, r in self.tool_replies if n == tool and abs(t - when) <= 3), None)
            if logged:
                step["reply"], step["from"] = self.settings.show_password(logged, ip), "log"
            else:
                known = next((t for t in self.settings.tools() if t.get("name") == tool), None)
                if known and code < 400:
                    step["reply"], step["from"] = self.settings.show_password(str(known.get("handler", "")), ip), "settings"
        elif name:
            step["title"] = f"Sent “{str(name)[:80]}”"

    def _describe(self, visit, steps):
        counts = Counter()
        for step in steps:
            counts[step["type"]] += step.get("count", 1)
        actions = [s for s in steps if s["type"] in ("command", "request", "data", "tool")]
        texts = [(s["decoy"], shape(s["title"] if s["type"] == "data" else s["sent"].split("\n")[0])) for s in actions]
        logins = counts["login"] + counts["guesses"]
        goals = find_goals(steps, actions, logins)
        place = self.places(visit.ip)
        clients = [c for c, _ in Counter(s["client"] for s in steps if s.get("client")).most_common(5)]
        tags = list(dict.fromkeys(t for s in steps for t in s["tags"]))
        tells = {}
        for s in steps:
            if s.get("tell"):
                tell = tells.setdefault(s["tell"], {"text": s["tell"], "steps": []})
                tell["steps"].append(s["n"])
        end = max([visit.start] + [t for t, _ in visit.events])
        # Look-alikes: the same actions in the same order, ignoring random ids and numbers
        known = {"data"} if all(s["type"] == "data" and not s["sent"] for s in actions) else set()
        key = json.dumps(texts[:300]) if actions and not known else f"{visit.ip}|{sorted({s['decoy'] for s in steps})}"
        return {
            "id": visit.id, "ip": visit.ip, **place, "start": visit.start, "end": end,
            "seconds": int(end - visit.start), "decoys": list(dict.fromkeys(s["decoy"] for s in steps)),
            "logins": logins, "commands": counts["command"], "requests": counts["request"],
            "data": sum(1 for s in actions if s["type"] == "data" and s["sent"]), "tools": counts["tool"],
            "letIn": any(s.get("used") for s in steps), "headline": headline(steps, goals, counts, logins),
            "goals": goals, "ai": tags, "clients": clients, "tells": list(tells.values()),
            "rhythm": rhythm(visit, actions, texts, logins), "sameAs": hashlib.sha256(key.encode()).hexdigest()[:12],
            "comparable": bool(actions and not known), "total": len(steps), "steps": steps[:MAX_STEPS],
        }

    def summaries(self, now):
        everything = [self.detail(v) for v in self.visits.values() if v.events]
        groups = Counter(d["sameAs"] for d in everything)
        owners = {}
        for d in everything:
            owners.setdefault(d["sameAs"], set()).add(d["ip"])
        skip = ("steps", "tells", "goals", "clients")
        rows = []
        for d in everything:
            same = groups[d["sameAs"]] if d["comparable"] else 1
            row = {k: v for k, v in d.items() if k not in skip}
            row.update(live=now - d["end"] < IDLE, same=groups[d["sameAs"]], verdict=verdict(d, same, len(owners[d["sameAs"]])))
            rows.append(row)
        return sorted(rows, key=lambda r: r["start"], reverse=True)


def fold(steps):
    """Long runs of password guesses read better as one step."""
    result, run = [], []

    def flush():
        if len(run) > FOLD:
            let_in = sum(1 for s in run if s["ok"])
            result.append({"t": run[0]["t"], "until": run[-1]["t"], "decoy": run[0]["decoy"], "type": "guesses", "from": "log",
                           "count": len(run), "letIn": let_in, "client": run[0]["client"],
                           "tags": list(dict.fromkeys(t for s in run for t in s["tags"])),
                           "title": f"Tried {plain(len(run), 'password')}",
                           "guesses": [[s["t"], s["user"], s["password"], s["ok"]] for s in run[:500]]})
        else:
            result.extend(run)
        run.clear()

    for step in steps:
        guess = step["type"] == "login" and not step.get("used")
        if run and (not guess or step["decoy"] != run[0]["decoy"]):
            flush()
        (run if guess else result).append(step)
    flush()
    return result


def find_goals(steps, actions, logins):
    found = {}
    for step in actions:
        if step["decoy"] in SHELL:
            table = SHELL_GOALS
        elif step["decoy"] == "web":
            table = WEB_GOALS
        else:
            continue
        text = step["sent"] if step["decoy"] in SHELL else step["title"] + "\n" + step["sent"].partition("\n\n")[2]
        label = next((label for label, pattern in table if re.search(pattern, text, re.I)), None)
        if label:
            step["goal"] = label
            found.setdefault(label, []).append(step["n"])
    probes = [s for s in actions if s["decoy"] == "mysql" and s["sent"]]
    if probes:
        kinds = {s["what"] for s in probes}
        label = "Trying to log in to MySQL" if kinds == {"a MySQL login"} else "Finding out what runs on the MySQL port"
        found[label] = [s["n"] for s in probes]
    tools = [s["n"] for s in actions if s["decoy"] == "ai"]
    if tools:
        spoke = any(s["tags"] for s in actions if s["decoy"] == "ai")  # scanners knock without speaking the tools' language
        found["Exploring the fake AI tools" if spoke else "Finding out what runs on port 8000"] = tools
    if logins > FOLD:
        found["Guessing passwords"] = [s["n"] for s in steps if s["type"] in ("login", "guesses")]
    if len(found) > 1:
        found.pop("Looking around the website", None)
    return [{"text": k, "steps": v} for k, v in sorted(found.items(), key=lambda item: -len(item[1]))]


def headline(steps, goals, counts, logins):
    if any("used a fake tool" in t for s in steps for t in s["tags"]):
        return "Used a fake AI tool"
    ranked = [label for label, _ in SHELL_GOALS[1:-1] + SHELL_GOALS[:1] + WEB_GOALS[:-1]]
    best = next((label for label in ranked if any(g["text"] == label for g in goals)), None)
    if best:
        return best
    if logins and not (counts["command"] or counts["request"] or counts["tool"]):
        return f"Tried {plain(logins, 'password')}"
    if logins > FOLD and counts["command"]:
        return "Guessed a password, then looked around"
    if goals:
        return goals[0]["text"]
    if counts["data"]:
        return "Connected to MySQL and sent nothing"
    return f"Tried {plain(logins, 'password')}" if logins else "Connected"


def rhythm(visit, actions, texts, logins):
    """How fast the visitor worked. Password guesses count only when there is little else."""
    if len(actions) >= 3:
        times, words, unit = [s["t"] for s in actions], [t[1] for t in texts], "action"
    else:
        times = [t for t, e in visit.events if e.get("Status") not in ("End", "Start")]
        words, unit = ["same"] * len(times), "step"
    gaps = [b - a for a, b in zip(times, times[1:])]
    label = pace(times, words)
    if label == "Adapting" and sum(s["type"] in ("command", "tool") for s in actions) < 4:
        label = "Unclear"  # uneven pauses mean little for web scans
    return {"pace": label, "count": len(times), "unit": unit, "span": int(times[-1] - times[0]) if times else 0,
            "median": statistics.median(gaps) if gaps else None, "longest": max(gaps) if gaps else None}


def verdict(detail, same, owners):
    """A label plus the evidence for it. No score: the log cannot support one."""
    r, reasons = detail["rhythm"], []
    if r["count"] >= 3:
        span = " within the same second" if r["span"] == 0 else f" in {r['span']} seconds" if 1 < r["span"] < 120 else ""
        reasons.append(f"{plain(r['count'], r['unit'])}{span}")
        if r["span"]:
            usual = "under 1 second" if r["median"] < 1 else spell(r["median"])
            reasons.append(f"Usual pause {usual}, longest {spell(r['longest'])}")
    library = next((m[0] for c in detail["clients"] if (m := LIBRARY.search(c))), None)
    if library:
        reasons.append(f"Connected with {library}, a tool for programs rather than people")
    if same > 1:
        reasons.append(f"The same steps appear in {plain(same - 1, 'other visit')}"
                       + (f", from {owners} addresses in total" if owners > 1 else ""))
    if detail["logins"] >= 20:
        reasons.append(f"{detail['logins']:,} password guesses")
    label = r["pace"]
    if label == "Unclear" and (library or same > 2 or detail["logins"] >= 20):
        label = "Likely scripted"
    if label == "Adapting":
        reasons.append("Varied steps with uneven pauses: possibly an AI agent, possibly a person")
    return {"label": label, "reasons": reasons or ["Too few steps to judge"]}
