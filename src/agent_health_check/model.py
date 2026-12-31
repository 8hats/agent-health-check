from dataclasses import dataclass, field
from datetime import datetime
import re
import time

DATE = "2026-12-31"
ENV_REF = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")


def is_env_ref(value):
    return isinstance(value, str) and bool(ENV_REF.fullmatch(value))
HARNESSES = ("openclaw", "hermes", "claude_code", "codex", "paperclip",
             "openrouter", "ollama", "unknown")
STATUSES = ("FAIL", "WARN", "PASS", "UNKNOWN")
DAY = 86400


@dataclass(frozen=True)
class ScanBounds:
    max_files: int = 500
    max_file_size_bytes: int = 10 * 1024 * 1024
    max_log_days: int = 30
    timeout_sec: float = 60

    def __post_init__(self):
        for value, maximum in zip(vars(self).values(), (500, 10485760, 30, 60)):
            if not 0 <= value <= maximum:
                raise ValueError("Invalid scan bound")


def timestamp(value):
    try:
        if type(value) in (int, float):
            return float(value / 1000 if value > 1e11 else value)
        if isinstance(value, str):
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return dt.timestamp()
    except (ValueError, OverflowError, OSError):
        pass
    return float("nan")


@dataclass
class Evidence:
    root: object
    bounds: ScanBounds
    now: float
    deadline: float
    harness: str = "unknown"
    version: str = ""
    config: dict = field(default_factory=dict)
    files: dict = field(default_factory=dict)
    docs: dict = field(default_factory=dict)
    logs: list = field(default_factory=list)
    databases: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    baseline: dict = field(default_factory=dict)
    bytes_read: int = 0
    log_count: int = 0
    below_fix: bool = False
    partial: bool = False
    inventory_partial: bool = False
    direct_key: bool = False
    full: bool = False

    def tick(self):
        if time.monotonic() >= self.deadline:
            raise TimeoutError

    def recent(self, when, days=30):
        return 0 <= self.now - when <= min(days, self.bounds.max_log_days) * DAY


@dataclass
class Result:
    codes: list = field(default_factory=list)
    passed: bool = False

    @property
    def status(self):
        if self.codes:
            return "FAIL" if any(code in FAILURES for code in self.codes) else "WARN"
        return "PASS" if self.passed else "UNKNOWN"


FAILURES = {
    "M5_CVE_BELOW_FIX": "Update OpenClaw and review advisory applicability.",
    "M5_PUBLIC_BIND_0000": "Restrict the gateway to loopback and review firewall rules.",
    "M5_AUTH_OFF": "Enable gateway authentication and remove bypass flags.",
    "M5_SECRET_MODE": "Restrict credential files to owner access (0600).",
    "M2_EXIT_78": "Review gateway configuration before restarting.",
    "M2_JOB_FAILED": "Inspect failed jobs and pending sends before replay.",
    "M4_RETRY_STORM": "Check repeated writes for duplicates before retrying.",
    "M1_NO_BACKUP": "Make an encrypted backup and test an isolated restore.",
}
ACTIONS = {**FAILURES,
    "M1_STALE": "Refresh the backup and verify retention.",
    "M1_CREDENTIALS": "Protect full archives as credentials.",
    "M1_PARTIAL": "Check partial QwenPaw archives for channel credentials.",
    "M1_RETENTION": "Export needed Claude transcripts before cleanup.",
    "M1_UNPINNED": "Pin the harness to a tested version.",
    "M2_RESTART": "Inspect gateway restart loops.",
    "M2_REPAIR": "Review repeated doctor/repair runs.",
    "M2_AUTH": "Review local authentication failures.",
    "M2_OVERDUE": "Check overdue schedules before re-enabling jobs.",
    "M2_EXIT": "Review nonzero gateway exits.",
    "M3_VERSION": "Compare the installed version with the last good run.",
    "M3_DEFAULTS": "Review local reasoning and cache defaults.",
    "M3_FILES": "Compare config, MCP and skill changes.",
    "M4_CACHE_DROP": "Inspect cache misses and prompt changes.",
    "M4_NO_CAP": "Review local proxy and spending limits.",
    "M4_DIRECT_KEY": "Review the uncovered spend path outside the proxy.",
    "M5_AUDIT_MIGRATION": "Verify audit-logs migration (#214053).",
    "M5_SKILL_SCOPE": "Review wildcard skill permissions and domains.",
    "M6_SINGLE_VENDOR": "Test a fallback with an independent provider.",
    "M6_HOSTED": "Export hosted memory before switching.",
    "M6_CONNECTOR": "Export account data before revoking the primary connector.",
    "M7_CUTOVER": "Disable imported schedules and check pending jobs.",
    "M7_EXTENSIONS": "Review platform-specific skills and plugins before migration.",
}
