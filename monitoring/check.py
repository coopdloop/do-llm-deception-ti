"""Run on the server: waits for Grafana and the replay app, then runs every dashboard query."""
import base64, json, pathlib, sys, time, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

env = (pathlib.Path(__file__).parent / ".env").read_text()
password = env.split("GF_SECURITY_ADMIN_PASSWORD=", 1)[1].splitlines()[0]
AUTH = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()
WANT = json.loads((pathlib.Path(__file__).parent / "dashboards/honeypot.json").read_text())


def get(path):
    req = urllib.request.Request("http://127.0.0.1:3000" + path, headers={"Authorization": AUTH})
    return json.load(urllib.request.urlopen(req, timeout=20))


def query(expr, ranged):
    now = time.time()
    args = {"query": expr}
    if ranged:
        args.update(start=int((now - 86400) * 1e9), end=int((now + 60) * 1e9), step="300")
    path = "/api/datasources/proxy/uid/loki/loki/api/v1/" + ("query_range?" if ranged else "query?")
    return get(path + urllib.parse.urlencode(args))["data"]["result"]


def wait(name, test, limit=180):
    start, error = time.time(), "no data yet"
    while time.time() - start < limit:
        try:
            if test():
                return print(f"ok    {name} ({time.time() - start:.0f}s)")
        except Exception as exc:
            error = exc
        time.sleep(0.5)
    sys.exit(f"FAIL  {name}: {error}")


def run(panel):
    target = panel["targets"][0]
    expr = target["expr"]
    for name, value in {"$__range": "24h", "$__auto": "5m", "$exclude": "none", "$only": ".*", "$decoy": ".+"}.items():
        expr = expr.replace(name, value)
    try:
        result = query(expr, target["queryType"] == "range")
    except urllib.error.HTTPError as exc:
        return False, f"FAIL  {panel['title']}: {exc.read()[:300]}"
    if panel["type"] == "stat":
        return True, f"ok    {panel['title']}: {result[0]['value'][1] if result else 0}"
    return True, f"ok    {panel['title']}: {len(result)} rows"


wait("Grafana and Loki answer", lambda: query("{job=`beelzebub`}", True))
wait("dashboard is current", lambda: [p["title"] for p in get("/api/dashboards/uid/honeypot")["dashboard"]["panels"]]
     == [p["title"] for p in WANT["panels"]], 60)
replay = lambda: json.load(urllib.request.urlopen("http://127.0.0.1:3001/api/visits", timeout=20))
wait("replay app answers with the decoys' settings", lambda: replay()["settings"], 60)
print(f"ok    replay app: {len(replay()['visits'])} visits")
with ThreadPoolExecutor(3) as pool:
    results = list(pool.map(run, [p for p in WANT["panels"] if "targets" in p]))
print("\n".join(text for _, text in results))
sys.exit(not all(ok for ok, _ in results))
