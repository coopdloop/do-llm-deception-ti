"""Read-only web app that replays honeypot visits. Reached only through the SSH tunnel."""
import ipaddress, json, os, pathlib, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from mmdb import Mmdb  # noqa: E402
from visits import Settings, Store  # noqa: E402

INPUTS = os.environ.get("INPUTS", "/honeypot/events.jsonl,/mcp/mcp.jsonl").split(",")
REPLIES = os.environ.get("REPLIES", "/decoys/replies.json")
GEOIP = pathlib.Path(os.environ.get("GEOIP", "/geoip"))
PORT = int(os.environ.get("PORT", "3001"))
FILES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}
# Everything shown here was written by attackers, so the browser may only run our own files
POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; "
          "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def place_finder():
    books = {}
    for name in ("country", "asn"):
        try:
            books[name] = Mmdb(GEOIP / f"{name}.mmdb")
        except (OSError, ValueError) as error:
            print(f"No {name} data: {error}", flush=True)
    known = {}

    def find(ip):
        if ip not in known:
            country = books["country"].get(ip).get("country", {}) if "country" in books else {}
            network = books["asn"].get(ip) if "asn" in books else {}
            known[ip] = {"country": country.get("names", {}).get("en", ""), "cc": country.get("iso_code", ""),
                         "network": network.get("autonomous_system_organization", "")}
        return known[ip]
    return find


store = Store(INPUTS, Settings(REPLIES), place_finder())
lock, checked = threading.Lock(), [0.0]


def current():
    if time.monotonic() - checked[0] > 2:
        store.refresh()
        checked[0] = time.monotonic()


def visits():
    with lock:
        current()
        return {"visits": store.summaries(time.time()), "settings": bool(store.settings.services)}


def visit(name):
    with lock:
        current()
        found = store.visits.get(name)
        return dict(store.detail(found)) if found else None


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "replay", "", 30

    def do_GET(self):
        host = self.headers.get("Host", "").rsplit(":", 1)[0]
        if host not in ("localhost", "127.0.0.1"):  # stops other websites reaching the tunnel by a trick name
            return self.answer(403, b"Open this through the SSH tunnel at localhost.", "text/plain")
        path = self.path.split("?")[0]
        if path in FILES:
            name, kind = FILES[path]
            return self.answer(200, (HERE / name).read_bytes(), kind)
        if path == "/api/visits":
            return self.data(visits())
        if path.startswith("/api/visits/"):
            found = visit(path.removeprefix("/api/visits/"))
            return self.data(found) if found else self.answer(404, b"No such visit", "text/plain")
        self.answer(404, b"Not found", "text/plain")

    def data(self, value):
        self.answer(200, json.dumps(value).encode(), "application/json")

    def answer(self, code, body, kind):
        self.send_response(code)
        for name, value in (("Content-Type", kind + "; charset=utf-8"), ("Content-Length", str(len(body))),
                            ("Content-Security-Policy", POLICY), ("X-Content-Type-Options", "nosniff"),
                            ("Referrer-Policy", "no-referrer"), ("Cross-Origin-Resource-Policy", "same-origin"),
                            ("Cache-Control", "no-store")):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"Replay app on port {PORT}", flush=True)
    ThreadingHTTPServer((os.environ.get("BIND", "0.0.0.0"), PORT), Handler).serve_forever()
