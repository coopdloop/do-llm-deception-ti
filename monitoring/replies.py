"""Run on the server: saves the decoys' pre-written replies so the replay app can look them up.

Usage: replies.py <services-folder> <output.json>
"""
import json, os, pathlib, sys
import yaml  # part of Ubuntu's own packages

services = {}
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.yaml")):
    conf = yaml.safe_load(path.read_text())
    keep = ("protocol", "address", "banner", "serverName", "passwordRegex", "commands", "fallbackCommand", "tools")
    services[conf.get("description", path.stem)] = {k: conf[k] for k in keep if conf.get(k)}
out = pathlib.Path(sys.argv[2])
out.parent.mkdir(exist_ok=True)
temp = out.with_suffix(".tmp")
temp.write_text(json.dumps(services, default=str))
os.chmod(temp, 0o644)
temp.replace(out)
