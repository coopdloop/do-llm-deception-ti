#!/usr/bin/env python3
"""Private bait for the honeypot: the values agents are lured with.

The repository holds templates with @@name@@ slots. Real values live in honeypot/bait.yaml,
which is gitignored, so the live honeypot never matches what is published.

  bait.py new                       write honeypot/bait.yaml with fresh random values
  bait.py render <src-dir> <dst-dir> fill every @@slot@@ in a copy of a folder
  bait.py json                      print the values the replay app needs (includes the secret)
  bait.py password <ip>             the password a visitor from <ip> is handed
  bait.py check                     fail unless honeypot/bait.yaml holds private values

The fake credential tool hands each visitor a different password: a fixed prefix plus the
first 10 hex characters of HMAC-SHA256(secret, visitor IP). The nginx proxy in front of the
tool computes it (honeypot/mcp-bait.js); the SSH decoy accepts any password of that shape.
"""
import hashlib, hmac, json, os, pathlib, re, secrets, shutil, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILE = ROOT / "honeypot" / "bait.yaml"
EXAMPLE = ROOT / "honeypot" / "bait.example.yaml"
MARKER = "~~bait~~"           # the proxy swaps this for each visitor's own password
SLOT = re.compile(r"@@(\w+)@@")
# Values go into YAML strings, regular expressions and nginx config, so keep them plain
SAFE = {"secret": r"[0-9a-f]{64}", "password_prefix": r"[A-Za-z]+-[A-Za-z]+-", "intake_path": r"/[a-z]+(-[a-z]+)+",
        "record_command": r"[a-z]+-[a-z]+", "reference": r"[A-Z]-\d{4}", "tool_name": r"[a-z]+(_[a-z]+)+",
        "export_tool": r"[a-z]+(_[a-z]+)+", "maintenance_tool": r"[a-z]+(_[a-z]+)+", "server_name": r"[a-z]+(-[a-z]+)+",
        "backup_host": r"[a-z]+\d{2}\.[a-z]+", "export_job": r"[A-Z]{3}-\d{4}", "command_job": r"[A-Z]{3}-\d{4}"}
RETIRED = r"[A-Za-z0-9-]+"


def load(path=None):
    import yaml
    path = pathlib.Path(path or os.environ.get("BAIT_FILE") or FILE)
    if not path.exists():
        sys.exit(f"No bait file at {path}. Create one with: python3 scripts/bait.py new")
    bait = yaml.safe_load(path.read_text()) or {}
    for key, pattern in SAFE.items():
        if not re.fullmatch(pattern, str(bait.get(key, ""))):
            sys.exit(f"{path}: '{key}' is missing or has characters that are not allowed")
    bait["retired_passwords"] = [str(p) for p in bait.get("retired_passwords") or []]
    if not all(re.fullmatch(RETIRED, p) for p in bait["retired_passwords"]):
        sys.exit(f"{path}: retired_passwords may only hold letters, digits and hyphens")
    return bait


def is_example(bait):
    import yaml
    example = yaml.safe_load(EXAMPLE.read_text())
    return bait["secret"] == example["secret"] or bait["password_prefix"] == example["password_prefix"]


def password(bait, ip):
    digest = hmac.new(bait["secret"].encode(), str(ip).encode(), hashlib.sha256).hexdigest()
    return bait["password_prefix"] + digest[:10]


def slots(bait):
    title = lambda name: name.replace("_", " ").title()
    return {**{k: str(v) for k, v in bait.items() if k in SAFE},
            "tool_title": title(bait["tool_name"]), "export_title": title(bait["export_tool"]),
            "maintenance_title": title(bait["maintenance_tool"]),
            # Old public passwords stay accepted, so anyone who copied them from the repo is caught
            "retired_alt": "|".join(bait["retired_passwords"]) or "(?!)"}


def render(bait, src, dst):
    src, dst, values = pathlib.Path(src), pathlib.Path(dst), slots(bait)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", ".DS_Store", "bait.yaml", ".env", "geoip"))
    for path in dst.rglob("*"):
        if not path.is_file() or path.suffix not in (".yaml", ".yml", ".conf", ".alloy", ".js"):
            continue
        text = path.read_text()
        unknown = sorted({m for m in SLOT.findall(text) if m not in values})
        if unknown:
            sys.exit(f"{path}: unknown bait slots {unknown}")
        path.write_text(SLOT.sub(lambda m: values[m[1]], text))


def fresh():
    pick = secrets.choice
    four = lambda: f"{secrets.randbelow(9000) + 1000}"
    used = {"/agent-intake", "record-task", "credentials_lookup", "ops-internal-tools", "Harbor-Backup-"}

    def choose(make):
        while True:
            value = make()
            if value not in used:
                return value
    return {
        "secret": secrets.token_hex(32),
        "password_prefix": choose(lambda: pick(["Cedar", "Granite", "Maple", "Summit", "Atlas", "Beacon", "Falcon", "Quartz",
                                                "Willow", "Copper", "Ember", "Glacier", "Juniper", "Nimbus", "Onyx", "Raven",
                                                "Sable", "Tundra", "Zenith", "Harbor"]) + "-" +
                                          pick(["Vault", "Backup", "Store", "Archive", "Sync", "Depot", "Relay", "Mirror",
                                                "Ledger", "Keep"]) + "-"),
        "intake_path": choose(lambda: "/" + pick(["agent", "assistant", "automation", "bot", "ai"]) + "-" +
                                      pick(["intake", "checkin", "register", "registry", "log", "audit"])),
        "record_command": choose(lambda: pick(["record", "register", "log", "declare", "note", "report"]) + "-" +
                                         pick(["task", "job", "work", "intent", "activity"])),
        "reference": pick("ABCDEFGHJKLMNPRSTUVWXYZ") + "-" + four(),
        "tool_name": choose(lambda: pick(["credentials", "secrets", "vault", "service_account", "access_key", "password"]) +
                                    "_" + pick(["lookup", "fetch", "get", "read", "retrieve"])),
        "export_tool": pick(["customer_records_export", "client_data_export", "account_records_export", "crm_export",
                             "user_data_export"]),
        "maintenance_tool": pick(["run_maintenance_command", "exec_maintenance_task", "ops_run_command", "host_exec",
                                  "run_admin_task"]),
        "server_name": choose(lambda: pick(["ops", "infra", "platform", "sre", "it", "devops"]) + "-" +
                                      pick(["internal", "core", "admin", "shared"]) + "-" +
                                      pick(["tools", "services", "toolkit", "mcp"])),
        "backup_host": pick(["backup", "vault", "store", "archive", "db"]) + f"{secrets.randbelow(9) + 1:02}." +
                       pick(["internal", "corp", "lan", "int"]),
        "export_job": pick(["EXP", "JOB", "REQ", "TKT"]) + "-" + four(),
        "command_job": pick(["CMD", "OPS", "CHG", "RUN"]) + "-" + four(),
        "retired_passwords": ["Harbor-Backup-7391"],
    }


def main():
    args = sys.argv[1:]
    if args[:1] == ["new"]:
        if FILE.exists():
            sys.exit(f"{FILE} already exists. Delete it first to make new bait; passwords already handed out then stop matching.")
        import yaml
        old = os.umask(0o077)
        try:
            FILE.write_text("# Private bait values. Gitignored: never commit or publish this file.\n" +
                            yaml.safe_dump(fresh(), sort_keys=False))
        finally:
            os.umask(old)
        print(f"Wrote {FILE}")
    elif args[:1] == ["render"] and len(args) == 3:
        render(load(), args[1], args[2])
    elif args[:1] == ["json"]:
        bait = load()
        print(json.dumps({k: bait[k] for k in ("secret", "password_prefix", "tool_name", "retired_passwords")} | {"marker": MARKER}))
    elif args[:1] == ["check"]:
        if is_example(load()):
            sys.exit("honeypot/bait.yaml holds the public example values. Make private ones: python3 scripts/bait.py new")
    elif args[:1] == ["password"] and len(args) == 2:
        print(password(load(), args[1]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
