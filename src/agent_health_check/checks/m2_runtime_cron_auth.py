import re
from ..model import Result, timestamp


AUTH_ERROR = re.compile(
    r"\b(?:unauthorized|auth(?:entication)? (?:failed|error)|invalid_grant|403 forbidden)\b"
    r"|\b(?:http(?:/\d(?:\.\d)?)?|status(?:_code)?)[ :=]+40[13]\b"
)


def check(e):
    r = Result()
    if e.harness == "ollama":
        e.notes.append(f"Local model declarations {len(e.config.get('models', []))}.")
        if e.config.get("daemon_running") is False:
            r.codes.append("M2_EXIT")
        r.passed = e.config.get("daemon_running") is True
        return r
    if not e.full:
        return r
    restarts = repairs = 0
    success = False
    for when, row in e.logs:
        line = str(row.get("message", "")).lower()
        code = re.search(r"\bexit(?: code)?[=: ]+(\d+)\b", line)
        value = code[1] if code else str(row.get("exit_code", ""))
        if value == "78":
            r.codes.append("M2_EXIT_78")
        elif value == "0" or "gateway ready" in line:
            success = True
        elif value.isdigit():
            r.codes.append("M2_EXIT")
        restarts += bool(re.search(r"\brestart(?:ed|ing)?\b", line)
                         and not re.search(r"\bno restart\b|\brestart (?:not required|unnecessary)\b", line))
        repairs += bool(re.search(r"\b(?:doctor|repair)\b", line))
        if AUTH_ERROR.search(line):
            r.codes.append("M2_AUTH")
    if restarts >= 3:
        r.codes.append("M2_RESTART")
    if repairs >= 2:
        r.codes.append("M2_REPAIR")
    jobs = []
    for path in ("cron.json", "cron/jobs.json", "schedules.json"):
        entries = e.docs.get(path, {}).get("jobs", [])
        if isinstance(entries, list):
            jobs.extend(entries)
        else:
            e.partial = True
    for job in jobs:
        if not isinstance(job, dict):
            e.partial = True
            continue
        if job.get("enabled") is False:
            continue
        state = job.get("state", job)
        if not isinstance(state, dict):
            e.partial = True
            continue
        last = timestamp(state.get("last_run", state.get("lastRunAtMs")))
        due = timestamp(state.get("next_run", state.get("nextRunAtMs")))
        if e.recent(last, 7) and state.get("status", state.get("lastStatus")) in ("failed", "error"):
            r.codes.append("M2_JOB_FAILED")
        if 0 < due < e.now and not last >= due:
            r.codes.append("M2_OVERDUE")
    r.codes = list(dict.fromkeys(r.codes))
    r.passed = success
    return r
