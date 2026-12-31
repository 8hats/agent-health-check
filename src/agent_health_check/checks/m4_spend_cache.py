import json
from decimal import Decimal

from ..model import Result, is_env_ref

READ_ONLY = frozenset(("read", "read_file", "list_dir", "grep", "cat", "view_file",
                       "ls", "search", "glob", "list_files", "get_file"))


def retry_storm(rows):
    windows = {}
    for when, row in rows:
        tool = row.get("tool")
        if not isinstance(tool, str):
            continue
        tool = tool.lower()
        if tool in READ_ONLY:
            continue
        key = json.dumps([tool, row.get("args"), row.get("model"), row.get("cron")],
                         sort_keys=True, ensure_ascii=False)
        window = windows.setdefault(key, [])
        window.append(when)
        while window[0] < when - 60:
            window.pop(0)
        if len(window) >= 5:
            return True
    return False


def check(e):
    r = Result()
    cfg = e.config
    proxy = cfg.get("proxy")
    cap = cfg.get("spend_cap")
    routed = proxy is True or isinstance(proxy, str) and bool(proxy.strip())
    covered = routed and type(cap) in (float, int) and 0 < cap < float("inf")
    if proxy is False or cap == 0:
        r.codes.append("M4_NO_CAP")
    raw_api_key = cfg.get("api_key")
    has_literal_key = bool(raw_api_key) and not is_env_ref(raw_api_key)
    if cfg.get("direct_api_key") or ((e.direct_key or has_literal_key) and not proxy):
        r.codes.append("M4_DIRECT_KEY")
    if proxy is not None or cap is not None:
        e.notes.append("Proxy and cap " + ("configured." if covered else "unverified."))
    r.passed = covered
    if not e.full:
        return r
    rows = sorted(e.logs, key=lambda pair: pair[0])
    if retry_storm(rows):
        r.codes.append("M4_RETRY_STORM")
    groups = {}
    for _, row in rows:
        key = (row.get("model"), row.get("cron"))
        if not all(isinstance(x, (str, type(None))) for x in key):
            continue
        totals = groups.setdefault(key, [0, 0.0, None])
        for i, field in enumerate(("tokens", "cost")):
            n = row.get(field)
            if type(n) in (int, float) and 0 <= n < 1e18:
                totals[i] += n
        rate = row.get("cache_hit_rate")
        if type(rate) in (int, float) and 0 <= rate <= 1:
            rate = Decimal(str(rate))
            if totals[2] is not None and totals[2] - rate >= Decimal("0.3"):
                r.codes.append("M4_CACHE_DROP")
            totals[2] = rate
    usage = False
    for i, (tokens, cost, _) in enumerate(groups.values(), 1):
        if tokens or cost:
            usage = True
            e.notes.append(f"Model/cron group {i} recorded {tokens} tokens and {cost:.4f} cost units.")
    r.passed &= usage
    r.codes = list(dict.fromkeys(r.codes))
    return r
