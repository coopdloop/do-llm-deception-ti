"""Writes dashboards/honeypot.json. Edit this file, not the JSON."""
import json
import pathlib

BASE = ("{job=`beelzebub`,protocol=~`$decoy`} | json ip=`event.SourceIp`,user=`event.User`,"
        "password=`event.Password`,command=`event.Command`,method=`event.HTTPMethod`,"
        "path=`event.RequestURI`,agent=`event.UserAgent`,ssh_client=`event.Client`,"
        "decoy=`event.Description` | ip!=`$exclude` | ip=~`$only`")
DS = {"type": "loki", "uid": "loki"}
BLUE = "#338ced"
NAMES = {"ip": "Source IP", "ai_signal": "Signal"}
panels = []


def add(kind, title, x, y, w, h, expr, options, mode="instant", field=None, **extra):
    panel = {"id": len(panels) + 1, "type": kind, "title": title,
             "gridPos": {"x": x, "y": y, "w": w, "h": h}, "options": options,
             "fieldConfig": field or {"defaults": {}, "overrides": []}, **extra}
    if expr:
        panel["datasource"] = DS
        panel["targets"] = [{"refId": "A", "datasource": DS, "expr": expr, "queryType": mode,
                             "legendFormat": "{{protocol}}" if kind == "timeseries" else ""}]
    panels.append(panel)


def stat(title, x, expr):
    add("stat", title, x, 0, 4, 4, expr,
        {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "none", "graphMode": "none"},
        field={"defaults": {"noValue": "0"}, "overrides": []})


def rows(fields):
    """Turn a Loki instant query into rows: one column per field, then Events."""
    names = {f: NAMES.get(f, f.capitalize()) for f in fields}
    order = {f: i for i, f in enumerate(fields)}
    return [{"id": "labelsToFields", "options": {}}, {"id": "merge", "options": {}},
            {"id": "organize", "options": {"excludeByName": {"Time": True},
                "indexByName": {**order, "Value #A": 9, "Value": 9},
                "renameByName": {**names, "Value #A": "Events", "Value": "Events"}}},
            {"id": "sortBy", "options": {"sort": [{"field": "Events", "desc": True}]}}]


def count_by(fields, keep=""):
    return f"sum by ({','.join(fields)}) (count_over_time({BASE}{keep} [$__range]))"


def override(name, **props):
    return {"matcher": {"id": "byName", "options": name},
            "properties": [{"id": k.replace("__", "."), "value": v} for k, v in props.items()]}


def table(title, x, y, w, fields, keep="", h=8, count_width=150):
    over = [override("Events", custom__width=count_width, min=0,
                     color={"mode": "fixed", "fixedColor": BLUE},
                     custom__cellOptions={"type": "gauge", "mode": "basic", "valueDisplayMode": "text"})]
    if "ip" in fields:
        over.append(override("Source IP", custom__width=150, links=[
            {"title": "Show only this IP",
             "url": "/d/honeypot?${__url_time_range}&var-only=${__value.raw}"},
            {"title": "Look up on AbuseIPDB", "targetBlank": True,
             "url": "https://www.abuseipdb.com/check/${__value.raw}"}]))
    add("table", title, x, y, w, h, f"topk(10, {count_by(fields, keep)})", {"showHeader": True},
        field={"defaults": {}, "overrides": over}, transformations=rows(fields))


stat("Events", 0, f"sum(count_over_time({BASE} [$__range]))")
stat("Different source IPs", 4, f"count({count_by(['ip'])})")
stat("Countries", 8, f"count({count_by(['country'], ' | country!=``')})")
stat("AI suspected (IPs)", 12, f"count({count_by(['ip'], ' | ai_signal!=``')})")
stat("Login attempts", 16, f"sum(count_over_time({BASE} | password!=`` [$__range]))")
# Shells only: the MySQL decoy logs raw bytes as "commands"
TYPED = " | protocol=~`SSH|TELNET` | command!=``"
stat("Commands run", 20, f"sum(count_over_time({BASE}{TYPED} [$__range]))")

# Validated order: neighbours in the stack stay distinguishable
COLORS = {"HTTP": BLUE, "MCP": "#e76624", "SSH": "#00a888", "TCP": "#d28e05", "TELNET": "#e24d8b"}
add("timeseries", "Events over time, by decoy type", 0, 4, 24, 8,
    f"sum by (protocol) (count_over_time({BASE} [$__auto]))",
    {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}}, "range",
    {"defaults": {"min": 0, "decimals": 0, "custom": {"drawStyle": "bars", "fillOpacity": 100,
        "lineWidth": 0, "barWidthFactor": 0.7, "stacking": {"mode": "normal"}}},
     "overrides": [override(n, color={"mode": "fixed", "fixedColor": c}) for n, c in COLORS.items()]},
    maxDataPoints=100)

table("AI suspected", 0, 12, 11, ["ip", "ai_signal"], " | ai_signal!=``", h=9)
add("logs", "What agents said they were doing", 11, 12, 13, 9,
    BASE + " | ai_signal=~`Strong.*` | json body=`event.Body` | line_format `{{.ip}}  "
           "{{if .mcp_said}}{{.mcp_said}}{{else if .body}}{{.body}}{{else if .command}}{{.command | replace \"|map[\" \": \"}}"
           "{{else if .path}}{{.path | replace \"+\" \" \" | replace \"%20\" \" \"}}"
           "{{else}}logged in with the planted password{{end}}`",
    {"showTime": True, "sortOrder": "Descending", "wrapLogMessage": True, "enableLogDetails": True}, "range",
    description="Agents' own words. They can be false or made up.")

NAMES["ai_client"] = "Client name"
table("AI clients that connected", 0, 21, 8, ["ip", "ai_client"], " | ai_client!=``", count_width=100)
SESSIONS = "{job=`sessions`} | ip!=`$exclude` | ip=~`$only`"
add("table", "Command sessions by pace", 8, 21, 8, 8,
    f"topk(10, sum by (pace,ip,kind) (count_over_time({SESSIONS} [$__range])))", {"showHeader": True},
    field={"defaults": {}, "overrides": [
        override("Events", displayName="Sessions", custom__width=90), override("Pace", custom__width=100),
        override("Kind", custom__width=80)]},
    transformations=rows(["pace", "ip", "kind"]),
    description="Scripted: commands arrive as fast as the network allows. Adapting: varied commands with "
                "uneven pauses, possibly an AI agent or a person. Unclear: too little to tell.")
add("logs", "Latest command sessions", 16, 21, 8, 8,
    SESSIONS + " | json actions=`session.actions`,seconds=`session.seconds`,first=`session.first` | line_format "
               "`{{.pace}}  {{.kind}}  {{.ip}}  {{.actions}} commands in {{.seconds}}s, starting: {{.first}}`",
    {"showTime": True, "sortOrder": "Descending", "wrapLogMessage": True, "enableLogDetails": True}, "range")

add("geomap", "Where connections come from", 0, 29, 14, 11,
    count_by(["country", "country_code"], " | country_code!=``"),
    {"view": {"id": "coords", "lat": 20, "lon": 10, "zoom": 1.6},
     "basemap": {"type": "default", "name": "Base map"},
     "controls": {"showZoom": True, "mouseWheelZoom": False, "showAttribution": True},
     "tooltip": {"mode": "details"},
     "layers": [{"type": "markers", "name": "Visitors", "tooltip": True,
        "location": {"mode": "lookup", "lookup": "country_code",
                     "gazetteer": "public/gazetteer/countries.json"},
        "config": {"showLegend": False, "style": {
            "color": {"fixed": BLUE}, "opacity": 0.7,
            "size": {"field": "Events", "fixed": 8, "min": 8, "max": 26},
            "symbol": {"mode": "fixed", "fixed": "img/icons/marker/circle.svg"}}}}]},
    transformations=[{"id": "labelsToFields", "options": {}}, {"id": "merge", "options": {}},
        {"id": "organize", "options": {"excludeByName": {"Time": True},
            "renameByName": {"country": "Country", "Value #A": "Events", "Value": "Events"}}}])
table("Top countries", 14, 29, 10, ["country"], " | country!=``", h=11)

table("Busiest source IPs", 0, 40, 14, ["ip", "country", "network"])
table("Top networks", 14, 40, 10, ["network"], " | network!=``")
table("Most-tried logins", 0, 48, 12, ["user", "password"], " | password!=``")
table("Commands typed by visitors", 12, 48, 12, ["command"], TYPED)
table("Most-requested web pages", 0, 56, 12, ["method", "path"], " | path!=``")
table("Client software", 12, 56, 12, ["software"],
      " | label_format software=`{{if .agent}}{{.agent}}{{else}}{{.ssh_client}}{{end}}` | software!=``")
table("Decoys touched", 0, 64, 8, ["decoy"], " | decoy!=``", h=10)
add("logs", "Latest events", 8, 64, 16, 10,
    BASE + " | line_format `{{.protocol}}  {{.ip}}  {{.country}}  {{.user}} {{.password}} "
           "{{.command}} {{.method}} {{.path}}`",
    {"showTime": True, "sortOrder": "Descending", "wrapLogMessage": True, "enableLogDetails": True}, "range")
add("text", "", 0, 74, 24, 2, None, {"mode": "markdown", "content":
    "Country and network data: [IP Geolocation by DB-IP](https://db-ip.com). "
    "Locations are approximate, and attackers often use other people's machines."})


def textbox(name, label, default):
    return {"name": name, "label": label, "type": "textbox", "query": default,
            "current": {"text": default, "value": default}}


dashboard = {
    "uid": "honeypot", "title": "Honeypot", "schemaVersion": 39, "refresh": "30s",
    "time": {"from": "now-24h", "to": "now"}, "panels": panels,
    "links": [{"type": "link", "title": "Clear filters", "url": "/d/honeypot", "icon": "dashboard"}],
    "templating": {"list": [
        {"name": "decoy", "label": "Decoy type", "type": "custom", "query": ",".join(COLORS),
         "multi": True, "includeAll": True, "allValue": ".+",
         "options": [{"text": "All", "value": "$__all", "selected": True}]
                    + [{"text": n, "value": n, "selected": False} for n in COLORS],
         "current": {"text": ["All"], "value": ["$__all"]}},
        textbox("exclude", "Hide this IP (yours)", "none"),
        textbox("only", "Show only this IP", ".*")]}}
out = pathlib.Path(__file__).parent / "dashboards" / "honeypot.json"
out.parent.mkdir(exist_ok=True)
out.write_text(json.dumps(dashboard, indent=1))
