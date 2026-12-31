from pathlib import Path
from ..model import Result


def check(e):
    r = Result()
    cfg = e.config
    primary = cfg.get("provider")
    fallbacks = cfg.get("fallback_providers")
    valid_primary = (isinstance(primary, str) and primary.strip()
                     and primary.strip().lower() != "auto")
    if valid_primary and isinstance(fallbacks, list):
        resolved_fb = [p.strip().lower() for p in fallbacks
                       if isinstance(p, str) and p.strip() and p.strip().lower() != "auto"]
        if any(p != primary.strip().lower() for p in resolved_fb):
            r.passed = True
        elif all(isinstance(p, str) for p in fallbacks) and (resolved_fb or fallbacks == []):
            r.codes.append("M6_SINGLE_VENDOR")
    if cfg.get("subscription") == "oauth":
        e.notes.append("Consumer OAuth dependency. Verify independent API access.")
        if not r.passed and not fallbacks and "M6_SINGLE_VENDOR" not in r.codes:
            r.codes.append("M6_SINGLE_VENDOR")
    mem = cfg.get("memory")
    if mem == "hosted" or (isinstance(mem, dict) and mem.get("provider") == "hosted"):
        r.codes.append("M6_HOSTED")
    elif (mem == "local" or (isinstance(mem, dict) and mem.get("provider") == "local")
          or any(Path(p).name.lower() == "memory.md" for p in e.files)):
        e.notes.append("Local memory present.")
    if cfg.get("connectors"):
        r.codes.append("M6_CONNECTOR")
        e.notes.append("Disconnecting a primary connector may reset account data. Export before revoking access.")
    return r
