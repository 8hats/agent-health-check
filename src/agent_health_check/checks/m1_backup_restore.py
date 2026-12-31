from ..model import DAY, Result, timestamp


def check(e):
    r = Result()
    claude = e.docs.get(".claude/settings.json", e.config if e.harness == "claude_code" else None)
    if claude is not None:
        days = claude.get("cleanupPeriodDays")
        if type(days) is int:
            if 0 <= days <= 30:
                r.codes.append("M1_RETENTION")
        else:
            e.notes.append("UNKNOWN Claude retention. Verify the 30-day cleanup default.")
    if not e.full:
        return r
    pin = e.config.get("pinned_version")
    if pin is False or isinstance(pin, str) and pin != e.version:
        r.codes.append("M1_UNPINNED")
    e.notes.append("Version pin " + ("matched" if pin == e.version else "unverified"))
    backups = []
    for path, info in e.files.items():
        if not (path.startswith("backups/") or path.startswith("backup.")):
            continue
        doc = e.docs.get(path, {})
        kind = doc.get("kind")
        if kind not in ("config", "full", "partial") and not path.endswith((".zip", ".tar.gz", ".tar", ".bak")):
            continue
        when = timestamp(doc.get("timestamp", info.st_mtime))
        if info.st_size and 0 < when <= e.now:
            backups.append(when)
        if kind == "full" or doc.get("credentials") is True:
            r.codes.append("M1_CREDENTIALS")
        elif kind == "partial" and doc.get("source") == "qwenpaw":
            r.codes.append("M1_PARTIAL")
        elif kind == "config":
            e.notes.append("Config-only backup. Verify memory and credentials separately.")
        else:
            e.notes.append("UNKNOWN archive scope. Check for embedded credentials.")
    if backups:
        age = int((e.now - max(backups)) / DAY)
        e.notes.append(f"Latest backup age {age} days.")
        if e.now - max(backups) > 7 * DAY:
            r.codes.append("M1_STALE")
        r.passed = pin == e.version
    elif not e.inventory_partial and e.config.get("backup_enabled") is False:
        r.codes.append("M1_NO_BACKUP")
    else:
        e.notes.append("UNKNOWN backup location. Supply a backup manifest.")
    return r
