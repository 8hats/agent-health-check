import json
from ..model import Result
from ..sqlite_safe import UNKNOWN


def check(e):
    r = Result()
    assets = []
    for path in e.files:
        if path.lower().endswith("memory.md") or (path.startswith("memory/") and path.endswith(".md")):
            assets.append(path)
        if path in ("cron.json", "cron/jobs.json", "schedules.json") and e.docs.get(path, {}).get("jobs"):
            assets.append(path)
            r.codes.append("M7_CUTOVER")
        if path in ("mcp.json", ".mcp.json") or path.startswith("mcp/"):
            assets.append(path)
        if path.startswith(("plugins/", "skills/")):
            e.notes.append("Platform extension " + json.dumps(path))
            r.codes.append("M7_EXTENSIONS")
    if "mcpServers" in e.config or "mcp_servers" in e.config:
        assets.append("embedded MCP config")
    if e.config.get("imported_routines"):
        r.codes.append("M7_CUTOVER")
    valid = True
    if e.harness == "hermes" and "state.db" not in e.databases:
        valid = False
        e.notes.append("state.db UNKNOWN. " + UNKNOWN[1])
    for path, (status, note) in e.databases.items():
        e.notes.append(json.dumps(path) + " " + status + " " + note)
        if status == "PASS":
            assets.append(path)
        else:
            valid = False
    e.notes.append("Portable assets " + json.dumps(assets))
    r.codes = list(dict.fromkeys(r.codes))
    r.passed = valid and bool(assets)
    return r
