import json
import os
from pathlib import Path
import re

from . import __version__
from .model import DATE, ACTIONS, FAILURES, HARNESSES, STATUSES

CHANNELS = ("github", "show_hn", "clawhub", "hermes_marketplace", "mcp_directory",
            "reddit", "seo", "partner", "unknown")
LABELS = ("Backup and restore", "Runtime, cron and auth", "Local drift", "Spend and cache",
          "Security and skills", "Vendor dependence", "Portability")
LIMITS = (
    "Restore success UNKNOWN. Run an isolated restore drill.",
    "Remote OAuth validity UNKNOWN. Verify with the provider.",
    "Server defaults and business quality UNKNOWN. Compare controlled evaluations.",
    "Remote billing caps UNKNOWN. Verify provider limits.",
    "Internet reachability UNKNOWN. Review firewall and NAT separately.",
    "Provider failover UNKNOWN. Exercise the fallback in isolation.",
    "Behavioral parity UNKNOWN. Replay in isolation before switching.",
)
FIXED = dict(schema_version="1", tool_version=__version__, advisory_snapshot_date=DATE)
FIELDS = set(FIXED) | {"harness_type", "source_channel", "module_statuses",
                       "aggregate_counts", "finding_codes"}
FORBIDDEN = re.compile(r"sk-|ghp_|xoxb-|AIza|AKIA|Bearer |@|/home/|/Users/|C:\\|"
                       r"(?:\d{1,3}\.){3}\d{1,3}|::", re.I)


def validate_share_payload(data):
    def require(ok):
        if not ok:
            raise ValueError("Unsafe share payload")

    def exact_keys(obj, keys):
        require(type(obj) is dict and all(type(k) is str for k in obj) and set(obj) == set(keys))

    exact_keys(data, FIELDS)
    for k, value in FIXED.items():
        require(type(data[k]) is str and data[k] == value)
    for k, values in (("harness_type", HARNESSES), ("source_channel", CHANNELS)):
        require(type(data[k]) is str and data[k] in values)
    statuses = data["module_statuses"]
    exact_keys(statuses, [f"M{i}" for i in range(1, 8)])
    require(all(type(v) is str and v in STATUSES for v in statuses.values()))
    counts = data["aggregate_counts"]
    exact_keys(counts, STATUSES)
    for key, n in counts.items():
        require(type(n) is int and n == list(statuses.values()).count(key))
    codes = data["finding_codes"]
    require(type(codes) is list and len(codes) <= len(ACTIONS))
    require(all(type(c) is str and c in ACTIONS for c in codes))
    require(len(set(codes)) == len(codes))
    require(not FORBIDDEN.search(json.dumps(data)))
    return True


def payload(e, results, channel):
    statuses = {k: r.status for k, r in results.items()}
    counts = {s: list(statuses.values()).count(s) for s in STATUSES}
    codes = {code for r in results.values() for code in r.codes}
    data = dict(FIXED, harness_type=e.harness, source_channel=channel,
                module_statuses=statuses, aggregate_counts=counts,
                finding_codes=[code for code in ACTIONS if code in codes])
    if codes - ACTIONS.keys():
        raise ValueError
    validate_share_payload(data)
    return data


def severity(code):
    return "FAIL" if code in FAILURES else "WARN"


def checks_text(selected=None):
    lines = []
    for i, label in enumerate(LABELS, 1):
        module = f"M{i}"
        if selected and not selected.startswith(module + "_"):
            continue
        lines.append(f"{module}  {label}")
        for code, action in ACTIONS.items():
            if code.startswith(module + "_") and (not selected or selected == code):
                lines.append(f"  {code}  {severity(code)}  {action}")
    return "\n".join(lines)


def diagnostic_report(e, data):
    findings = [
        dict(code=code, module=code.split("_", 1)[0], severity=severity(code), action=ACTIONS[code])
        for code in data["finding_codes"]
    ]
    return dict(data, findings=findings, partial=e.partial, inventory_partial=e.inventory_partial)


def sarif_report(data):
    def level(code):
        return "error" if severity(code) == "FAIL" else "warning"

    rules = [
        {"id": code, "shortDescription": {"text": action},
         "defaultConfiguration": {"level": level(code)}}
        for code, action in ACTIONS.items()
    ]
    driver = {"name": "agent-health-check", "semanticVersion": __version__, "rules": rules}
    results = [
        {"ruleId": code, "level": level(code), "message": {"text": ACTIONS[code]},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "profile"}}}]}
        for code in data["finding_codes"]
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }


def screen(e, data):
    basis = "dated successful local snapshot" if e.baseline else "UNKNOWN (no verified local snapshot)"
    lines = [f"Agent Health Check {__version__} | {e.harness} | offline",
             f"advisory_snapshot_date {DATE} | last_known_good {basis}"]
    for (key, status), name in zip(data["module_statuses"].items(), LABELS):
        lines.append(f"{key}  {name:24} {status}")
    lines.append("   ".join(f"{n} {s}" for s, n in data["aggregate_counts"].items()))
    lines.append("Top 3 Risks to Fix First")
    codes = data["finding_codes"]
    for i, code in enumerate(codes[:3], 1):
        label = f"{code} — " if code == "M5_CVE_BELOW_FIX" else ""
        lines.append(f"{i}. {label}{ACTIONS[code]}")
    counts = data["aggregate_counts"]
    if (counts["PASS"] and not counts["FAIL"] and not counts["WARN"]
            and not codes and not e.partial and not e.below_fix):
        lines.append("No confirmed risks in available evidence.")
    if e.partial:
        lines.append("Incomplete scan. Check permissions, formats, links and limits.")
    if e.harness == "hermes" and "state.db" not in e.databases:
        lines.append("SQLite UNKNOWN. Supply a readable state.db snapshot.")
    if any(status == "UNKNOWN" for status, _ in e.databases.values()):
        lines.append("SQLite UNKNOWN. Retry with an unlocked rollback-mode snapshot.")
    lines.extend(n for n in e.notes if (n.startswith("CVE-") and "below fix" in n)
                 or n.startswith("UNKNOWN format"))
    lines.extend(dict.fromkeys(n for n in e.notes if n.startswith("Config-only backup.")))
    if "M7_CUTOVER" in codes:
        lines.append("Cutover warning: disable imports and check pending jobs before switching.")
    lines.extend(["UNKNOWN locally: restore success, remote OAuth, provider caps, server defaults,",
                  "internet reachability and behavioral parity. Verify separately in isolation."])
    return "\n".join(lines)


def private_report(e, data):
    lines = ["# PRIVATE — DO NOT SHARE DIRECTLY", "", "    " + json.dumps(str(e.root)),
             "", "~~~", screen(e, data), "~~~", ""]
    lines.extend(f"- {code} — {ACTIONS[code]}" for code in data["finding_codes"])
    lines.extend(["", "## Evidence and limits", ""])
    lines.extend("    " + note for note in (*e.notes, *LIMITS))
    lines.extend(["", "## Cutover Safety Check", "",
                  "Imported routines may start active. Check target behavior before cutover.",
                  "Disable schedules and outbound sends, inspect pending jobs and prevent duplicates."])
    return "\n".join(lines) + "\n"


def write_new(path, content, root):
    path = Path(path)
    _write_batch(path.parent, [(path.name, content)], root)


def _write_batch(directory, files, root):
    directory = directory.resolve(strict=True)
    root = root.resolve(strict=True)
    if directory.is_relative_to(root):
        raise ValueError
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    parent = os.open("/", flags)
    try:
        target = root.stat()
        for part in directory.parts[1:]:
            child = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = child
            if os.path.samestat(os.fstat(parent), target):
                raise ValueError
        created = []
        try:
            for name, content in files:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=parent)
                with os.fdopen(fd, "w", encoding="utf-8") as out:
                    created.append((name, os.fstat(fd)))
                    out.write(content)
        except Exception:
            for name, info in reversed(created):
                try:
                    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    if os.path.samestat(info, current):
                        os.unlink(name, dir_fd=parent)
                except FileNotFoundError:
                    continue
            raise
    finally:
        os.close(parent)


def share(directory, data, root, *, preview=None):
    validate_share_payload(data)
    body = json.dumps(data, indent=2) + "\n"
    md = "```json\n" + body + "```\n"
    print(body, md, sep="", end="", file=preview, flush=True)
    _write_batch(directory, [("agent-health-share.json", body),
                            ("agent-health-share.md", md)], root)
