import json
import re
from ..model import Result, is_env_ref

FIXED = {"CVE-2026-25253": (2026, 1, 29), "CVE-2026-28446": (2026, 2, 2)}


def advisories(e):
    if not re.fullmatch(r"\d{4}\.\d{1,2}\.\d{1,6}", e.version):
        return False
    version = tuple(map(int, e.version.split(".")))
    for cve, fixed in FIXED.items():
        note = "below fix, review applicability" if version < fixed else "outside affected version range"
        e.notes.append(f"{cve} {note}.")
    if version < FIXED["CVE-2026-28446"]:
        e.notes.append("Check voice-call extension and allowlist or pairing policy.")
    return any(version < fixed for fixed in FIXED.values())


SECRET_KEY = re.compile(r"(?:api[_-]?key|token|password|secret|private[_-]?key)$", re.I)


def contains_secret(doc):
    pending = [doc]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if value and SECRET_KEY.search(key) and not is_env_ref(value):
                    return True
                if isinstance(value, (dict, list)):
                    pending.append(value)
        elif isinstance(node, list):
            pending.extend(node)
    return False


def check(e):
    r = Result()
    gateway = e.config.get("gateway", e.config)
    if not isinstance(gateway, dict):
        gateway = {}
    bind = gateway.get("bind", gateway.get("host"))
    if bind in ("0.0.0.0", "::", "lan"):
        r.codes.append("M5_PUBLIC_BIND_0000")
    auth = gateway.get("auth", gateway.get("auth_enabled"))
    bypass = (isinstance(auth, dict) and auth.get("bypass") is True) or (
        isinstance(gateway.get("controlUi"), dict) and
        gateway["controlUi"].get("dangerouslyDisableDeviceAuth") is True)
    if isinstance(auth, dict):
        auth = auth.get("enabled", auth.get("mode"))
    if bypass or auth is False or auth in ("none", "disabled") or any(
            gateway.get(flag) is True for flag in ("bypass", "auth_bypass", "disableAuth")):
        r.codes.append("M5_AUTH_OFF")
    if e.harness == "openclaw" and e.version == "2026.12.3":
        r.codes.append("M5_AUDIT_MIGRATION")
    secret_files = {name for name, obj in e.docs.items() if contains_secret(obj)}
    for path, info in e.files.items():
        if path in secret_files or path.split("/")[-1] in (".env", "auth.json", "credentials.json", "secrets.json", "auth-profiles.json") or path.endswith(".key"):
            if info.st_mode & 0o077:
                r.codes.append("M5_SECRET_MODE")
        if path.startswith("skills/") and path.lower().endswith(("skill.json", "skill.md", "manifest.json")):
            doc = e.docs.get(path, {})
            scope = {k: doc.get(k, "UNKNOWN") for k in ("version", "permissions", "domains")}
            e.notes.append("Skill " + json.dumps([path, scope]))
            if any(isinstance(scope[k], (list, str)) and "*" in scope[k]
                   for k in ("permissions", "domains")):
                r.codes.append("M5_SKILL_SCOPE")
    r.passed = bind in ("127.0.0.1", "::1", "loopback", "localhost") and (
        auth is True or auth in ("token", "password"))
    r.codes = list(dict.fromkeys(r.codes))
    return r
