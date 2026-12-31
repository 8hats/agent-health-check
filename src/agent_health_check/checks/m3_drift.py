from ..model import Result


def check(e):
    r = Result()
    old = e.baseline
    if not old:
        e.notes.append("UNKNOWN local drift. Supply a dated successful snapshot.")
        return r
    if old.get("version") and e.version != old["version"]:
        r.codes.append("M3_VERSION")
    current = e.config.get("runtime_defaults")
    defaults = old.get("runtime_defaults")
    if isinstance(current, dict) and isinstance(defaults, dict) and current != defaults:
        r.codes.append("M3_DEFAULTS")
    times = old.get("mtimes")
    if not e.inventory_partial and isinstance(times, dict) and times:
        actual = {p: f.st_mtime for p, f in e.files.items()
                  if p in times or p.startswith(("skills/", "mcp/"))
                  or p in ("openclaw.json", "config.json", "hermes.json", "config.yaml", "mcp.json", ".mcp.json")}
        if times != actual:
            r.codes.append("M3_FILES")
        r.passed = bool(old.get("version") and current and defaults)
    return r
