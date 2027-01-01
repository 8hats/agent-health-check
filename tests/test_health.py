import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from agent_health_check import sqlite_safe
from agent_health_check.checks.m4_spend_cache import retry_storm, READ_ONLY
from agent_health_check.cli import main
from agent_health_check.model import ACTIONS, FAILURES, ScanBounds, DAY
from agent_health_check.reports import LABELS, payload, share, validate_share_payload, private_report
from agent_health_check.scan import _strip_json_comments_and_trailing_commas, scan

FIX = Path(__file__).resolve().parents[1] / "fixtures"
BROKEN = FIX / "broken_openclaw"
HEALTHY = FIX / "healthy_hermes"
NOW = 1798718400


def digest(root):
    return {str(p): (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mode, p.stat().st_mtime_ns)
            for p in root.rglob("*") if p.is_file()}


def invoke(*args):
    with contextlib.redirect_stdout(io.StringIO()) as output:
        code = main(list(map(str, args)))
    return code, output.getvalue()


class Checks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)
        self.root = self.out / "scan"
        self.root.mkdir()

    def put(self, name, **data):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(json.dumps(data))
        return path

    def profile(self, **data):
        self.put("openclaw.json", version="2026.10.2", **data)
        return scan(self.root, now=NOW)

    def test_broken_all_modules(self):
        e, results = scan(BROKEN, now=NOW)
        self.assertEqual([r.status for r in results.values()], "FAIL FAIL WARN FAIL FAIL WARN WARN".split())
        codes = payload(e, results, "unknown")["finding_codes"]
        for c in ("M1_NO_BACKUP M1_UNPINNED M2_EXIT_78 M2_RESTART M2_REPAIR M2_AUTH M2_JOB_FAILED "
                  "M2_OVERDUE M3_DEFAULTS M3_FILES M3_VERSION M4_CACHE_DROP M4_RETRY_STORM "
                  "M4_NO_CAP M4_DIRECT_KEY M5_PUBLIC_BIND_0000 M5_SECRET_MODE M5_AUTH_OFF "
                  "M5_AUDIT_MIGRATION M6_SINGLE_VENDOR M6_CONNECTOR M6_HOSTED M7_CUTOVER").split():
            self.assertIn(c, codes)
        report = private_report(e, payload(e, results, "unknown"))
        self.assertIn("6000 tokens", report)
        self.assertIn("Behavioral parity UNKNOWN", report)

    def test_healthy(self):
        # Git does not preserve mode 0600. Set it only on a disposable copy.
        healthy = shutil.copytree(HEALTHY, self.out / "healthy")
        (healthy / ".env").chmod(0o600)
        e, results = scan(healthy, now=NOW)
        self.assertEqual(e.databases["state.db"][0], "PASS")
        self.assertEqual([r.status for r in results.values()], "PASS PASS UNKNOWN PASS PASS PASS PASS".split())

    def test_malformed_and_missing(self):
        for root in (FIX / "malformed_setup", self.root, self.root / "missing"):
            e, results = scan(root)
            self.assertTrue(all(r.status == "UNKNOWN" for r in results.values()))
            self.assertEqual(invoke("--path", root)[0], 0)

    def test_immutability(self):
        before = digest(FIX)
        for root in FIX.iterdir():
            scan(root)
        self.assertEqual(before, digest(FIX))

    def test_backup_and_claude(self):
        self.put("backups/manifest.json", kind="full", timestamp=NOW - 8 * DAY)
        self.put("backups/more.json", kind="partial", source="qwenpaw", timestamp=NOW - 9 * DAY)
        self.put(".claude/settings.json", cleanupPeriodDays=30)
        _, r = self.profile()
        self.assertCountEqual(r["M1"].codes, ["M1_CREDENTIALS", "M1_STALE", "M1_PARTIAL", "M1_RETENTION"])

    def test_old_logs_and_jobs(self):
        self.put("cron/jobs.json", jobs=[dict(last_run=NOW-8*DAY, status="failed")])
        (self.root/"gateway.log").write_text("2025-12-30 gateway exit 78\n")
        self.assertEqual(self.profile()[1]["M2"].status, "UNKNOWN")

    def test_drift(self):
        self.put("mcp.json")
        self.profile(runtime_defaults={"cache": True})
        self.put("last_known_good.json", success=True, timestamp=NOW-10, version="2026.10.2",
                 runtime_defaults={"cache": True},
                 mtimes={p.name: p.stat().st_mtime for p in self.root.iterdir()})
        self.assertEqual(scan(self.root, now=NOW)[1]["M3"].status, "PASS")
        os.utime(self.root/"mcp.json", (1, 1))
        self.assertEqual(scan(self.root, now=NOW)[1]["M3"].codes, ["M3_FILES"])

    def test_retry_filter(self):
        for name in READ_ONLY:
            self.assertFalse(retry_storm([(i, {"tool": name}) for i in range(20)]))
        self.assertTrue(retry_storm([(i, {"tool": "write"}) for i in range(5)]))
        self.assertFalse(retry_storm([(i*30, {"tool": "write"}) for i in range(5)]))

    def test_interleaved_retries_and_empty_cron(self):
        rows = [(i, {"tool": "write", "args": {"id": i % 2}}) for i in range(9)]
        self.assertTrue(retry_storm(rows))
        self.assertFalse(retry_storm(rows[:-1]))
        self.put("cron.json", jobs=[])
        self.assertNotIn("M7_CUTOVER", self.profile()[1]["M7"].codes)

    def test_skills_and_plugins(self):
        self.put("skills/a/skill.json", permissions=["*"], domains=["example.org"], version="1.2")
        e, r = self.profile(gateway={"bind": "::", "auth_bypass": True})
        self.assertIn("M5_SKILL_SCOPE", r["M5"].codes)
        self.assertIn("M7_EXTENSIONS", r["M7"].codes)
        self.assertIn("example.org", str(e.notes))
        self.assertNotIn("example.org", str(payload(e, r, "github")))

    def test_advisory_outside_matrix(self):
        self.put("openclaw.json", version="2026.1.28")
        e, r = scan(self.root)
        self.assertEqual(r["M5"].status, "FAIL")
        self.assertIn("M5_CVE_BELOW_FIX", payload(e, r, "unknown")["finding_codes"])
        code, output = invoke("--path", self.root)
        self.assertEqual(code, 0)
        self.assertRegex(output, r"M5 +Security and skills +FAIL")
        self.assertIn("M5_CVE_BELOW_FIX", output)
        self.assertNotIn("No confirmed risks", output)
        for cve in ("25253", "28446"):
            self.assertIn(cve + " below fix", str(e.notes))

    def test_basic_profiles(self):
        for h in ("codex", "paperclip", "openrouter", "ollama", "claude_code"):
            self.put("config.json", harness=h, gateway={"auth": False}, api_key="fake")
            e, r = scan(self.root)
            self.assertEqual(h, e.harness)
            self.assertEqual(r["M5"].status, "FAIL")
            self.assertIn("M4_DIRECT_KEY", r["M4"].codes)
            self.assertEqual(r["M3"].status, "UNKNOWN")

    def test_bounds_and_links(self):
        self.profile()
        (self.root/"other").symlink_to(BROKEN)
        e, results = scan(self.root)
        self.assertNotIn("other/.env", e.files)
        self.assertTrue(all(r.status == "UNKNOWN" for r in results.values()))
        for bounds in (ScanBounds(max_files=0), ScanBounds(timeout_sec=0), ScanBounds(max_file_size_bytes=1)):
            self.assertTrue(scan(self.root, bounds)[0].partial)
        with self.assertRaises(ValueError):
            ScanBounds(max_files=501)

    def test_sqlite_lock_corrupt_missing(self):
        path = self.root/"state?#.db"
        for db in (path, FIX/"malformed_setup/state.db"):
            self.assertEqual(sqlite_safe.probe(db)[0], "UNKNOWN")
        with contextlib.closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE sessions(id)")
            self.assertEqual(sqlite_safe.probe(path)[0], "PASS")
            db.execute("BEGIN EXCLUSIVE")
            self.assertEqual(sqlite_safe.probe(path)[0], "UNKNOWN")
        self.assertNotIn("immutable=1", Path(sqlite_safe.__file__).read_text().replace(" ", ""))

    def test_wal_no_sidecars(self):
        path = self.root/"state.db"
        with contextlib.closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE sessions(id)")
        before = digest(self.root)
        self.assertEqual(sqlite_safe.probe(path)[0], "UNKNOWN")
        self.assertEqual(before, digest(self.root))

    def test_private_and_output_guards(self):
        local = self.out/"private.md"
        self.assertEqual(invoke("--demo", "--write-local", local)[0], 0)
        self.assertEqual(local.stat().st_mode & 0o777, 0o600)
        self.assertIn("PRIVATE — DO NOT SHARE DIRECTLY", local.read_text())
        link = self.out/"link"
        link.symlink_to(local)
        alias = self.out/"alias"
        alias.symlink_to(self.root)
        for path in (local, link, alias/"report", self.root/"report"):
            self.assertEqual(invoke("--path", self.root, "--write-local", path)[0], 2)
        self.assertFalse((self.root/"report").exists())
        self.assertEqual(invoke("--path", self.root, "--share-redacted", self.root)[0], 2)

    def test_fail_closed(self):
        data = payload(*scan(BROKEN, now=NOW), "reddit")
        self.assertTrue(validate_share_payload(data))
        for bad in ("hello", "sk-x", "ghp_x", "xoxb-x", "AIzaXYZ", "AKIA", "Bearer x",
                    "a@b.com", "/home/x", "/Users/z", "C:\\x", "127.0.0.1", "::1", None, 1):
            for key in ("source_channel", "tool_version", "harness_type", "extra"):
                with self.assertRaises(ValueError):
                    validate_share_payload({**data, key: bad})
            with self.assertRaises(ValueError):
                share(self.out, dict(data, finding_codes=[bad]), BROKEN)
        for key, sub, bad in (("aggregate_counts", "WARN", True), ("module_statuses", "M1", "OK"),
                              ("module_statuses", "extra", "FAIL")):
            clone = copy.deepcopy(data)
            clone[key][sub] = bad
            with self.assertRaises(ValueError):
                validate_share_payload(clone)
        self.assertEqual(list(self.out.iterdir()), [self.root])

    def test_offline_and_previews(self):
        with patch("socket.socket", side_effect=AssertionError), patch("socket.create_connection", side_effect=AssertionError):
            self.assertEqual(invoke("--online-check")[0], 0)
            self.assertEqual(invoke("--path", HEALTHY)[0], 0)
            code, screen = invoke("--demo", "--share-redacted", self.out, "--source-channel", "partner")
        self.assertEqual(code, 0)
        for ext in ("json", "md"):
            body = (self.out/f"agent-health-share.{ext}").read_text()
            self.assertIn(body, screen)
        self.assertNotIn("FAKE_TEST_TOKEN", screen)
        self.assertNotIn("0.0.0.0", screen)
        self.assertNotIn("/home/", screen)

    def test_invalid_cli_private(self):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            main(["--demo", "--source-channel", "Bearer SECRET"])
        self.assertNotIn("SECRET", err.getvalue())

    def test_native_model_routes(self):
        e, r = self.profile(agents={"defaults":{"model":{"primary":"one/chat", "fallbacks":["two/chat"]}}},
                            models={"providers":{"one":{"apiKey":"ghp_TEST"}}})
        self.assertEqual(r["M6"].status, "PASS")
        self.assertIn("M4_DIRECT_KEY", r["M4"].codes)
        self.assertNotIn("ghp_TEST", invoke("--path", self.root)[1])

    def test_hermes_yaml_and_codex_toml(self):
        (self.root/"config.yaml").write_text("version: v1.0.1\ngateway:\n  bind: 127.0.0.1\n  auth: true\n")
        e, r = scan(self.root)
        self.assertEqual(e.harness, "hermes")
        self.assertEqual(r["M5"].status, "PASS")
        self.assertEqual(r["M7"].status, "UNKNOWN")
        other = self.out/"codex"
        other.mkdir()
        (other/"config.toml").write_text('[mcp_servers.files]\ncommand = "local"\n')
        self.assertEqual(scan(other)[1]["M7"].status, "PASS")

    def test_no_evidence_no_pass(self):
        e, r = self.profile()
        self.assertTrue(all(item.status == "UNKNOWN" for item in r.values()))

    def test_invalid_shapes(self):
        for value in ([], {}, False, None, 3.5):
            self.put("cron.json", jobs=[value])
            self.profile(gateway=value, runtime_defaults=value, fallback_providers=value,
                         model=value, models=value, proxy=value, subscription=value)
            self.assertEqual(invoke("--path", self.root)[0], 0)

    def test_large_metadata_and_limits_preserve_findings(self):
        for name in ("backups/archive.zip", "transcripts/session.jsonl"):
            path = self.root / name
            path.parent.mkdir()
            with path.open("wb") as stream:
                stream.truncate(33 * 1024 * 1024)
        e, r = self.profile(gateway={"bind": "0.0.0.0", "auth": False})
        self.assertFalse(e.partial)
        self.assertEqual(e.bytes_read, (self.root / "openclaw.json").stat().st_size)
        self.put("last_known_good.json", success=True, timestamp=NOW-1,
                 version="2026.10.1", mtimes={"missing": 0})
        (self.root / "big.log").write_bytes(b"x" * 1024)
        for bounds in (ScanBounds(max_files=2), ScanBounds(max_file_size_bytes=512)):
            e, r = scan(self.root, bounds, NOW)
            self.assertTrue(e.partial)
            self.assertEqual(r["M3"].codes, ["M3_VERSION"])
            self.assertIn("M5_PUBLIC_BIND_0000", r["M5"].codes)
            self.assertIn("M5_AUTH_OFF", r["M5"].codes)

    def test_total_byte_limit_preserves_findings(self):
        self.profile(auth=False)
        for i in range(4):
            (self.root / f"{i}.json").write_bytes(b"{}" + b" " * (9 * 1024 * 1024))
        e, r = scan(self.root)
        self.assertTrue(e.partial)
        self.assertLessEqual(e.bytes_read, 32 * 1024 * 1024)
        self.assertIn("M5_AUTH_OFF", r["M5"].codes)

    def test_timeout_keeps_collected_logs(self):
        (self.root / "gateway.log").write_text("2026-12-30 exit 78\n")
        self.profile(auth=False)
        def expire_after_log(e):
            if e.logs:
                raise TimeoutError
        with patch("agent_health_check.model.Evidence.tick", expire_after_log):
            e, r = scan(self.root, now=NOW)
        self.assertTrue(e.partial)
        self.assertIn("M2_EXIT_78", r["M2"].codes)
        self.assertIn("M5_AUTH_OFF", r["M5"].codes)

    def test_unreadable_subdirectory(self):
        self.profile()
        (self.root / "blocked").mkdir()
        self.put("skills/ok/skill.json", permissions=["*"])
        original = os.open
        def restricted(path, *args, **kwargs):
            if path == "blocked":
                raise PermissionError
            return original(path, *args, **kwargs)
        with patch("os.open", restricted):
            e, r = scan(self.root)
        self.assertTrue(e.partial)
        self.assertIn("M5_SKILL_SCOPE", r["M5"].codes)

    def test_retention_alone_is_not_backup(self):
        self.put(".claude/settings.json", cleanupPeriodDays=90)
        _, r = self.profile(pinned_version="2026.10.2")
        self.assertEqual(r["M1"].status, "UNKNOWN")

    def test_nested_credentials(self):
        for fields in ({"gateway": {"bind": "loopback", "auth": {"mode": "token", "token": "fake"}}},
                       {"env": {"SERVICE_API_KEY": "fake"}},
                       {"channels": [{"botToken": "fake"}]}):
            path = self.put("openclaw.json", version="2026.10.2", **fields)
            path.chmod(0o644)
            result = scan(self.root)[1]["M5"]
            self.assertEqual(result.status, "FAIL")
            self.assertIn("M5_SECRET_MODE", result.codes)
            path.chmod(0o600)
            self.assertNotIn("M5_SECRET_MODE", scan(self.root)[1]["M5"].codes)

    def test_yaml_depth_and_booleans(self):
        path = self.root / "config.yaml"
        prefix = "version: v1.0.1\ngateway:\n"
        path.write_text(prefix + "  auth:\n    enabled: false\n  bind: 0.0.0.0\n")
        e, r = scan(self.root)
        self.assertFalse(e.partial)
        self.assertIn("config.yaml", e.docs)
        self.assertIn("M5_AUTH_OFF", r["M5"].codes)
        self.assertIn("M5_PUBLIC_BIND_0000", r["M5"].codes)
        self.assertNotIn("No confirmed risks", invoke("--path", self.root)[1])
        for bad_yaml in (
            "version: v1.0.1\nanchor: &a\n  x: 1\nref: *a\n",
            "version: v1.0.1\nnote: |\n  multiline\n",
            "version: v1.0.1\ngateway:\n\tbind: 127.0.0.1\n",
            "version: v1.0.1\n" + "".join("  " * i + f"k{i}:\n" for i in range(18)) + "  " * 18 + "v: 1\n",
        ):
            path.write_text(bad_yaml)
            e, _ = scan(self.root)
            self.assertTrue(e.partial)
            self.assertNotIn("config.yaml", e.docs)
        for flag in ("False", "no", "NO", "off", "YeS", "TRUE", "on"):
            path.write_text(prefix + f"  auth: {flag}\n  bind: loopback\nproxy: YES\n")
            e, r = scan(self.root)
            self.assertFalse(e.partial)
            self.assertIs(e.config["proxy"], True)
            self.assertEqual(r["M5"].status, "PASS" if flag in ("YeS", "TRUE", "on") else "FAIL")

    def test_real_hermes_nested_config_yaml(self):
        (self.root / "VERSION").write_text("v1.1.2\n")
        (self.root / "memories").mkdir()
        (self.root / "memories" / "MEMORY.md").write_text("# Memory\n")
        (self.root / "config.yaml").write_text(
            "_config_version: 68\n"
            "database:\n"
            '  journal_mode: "wal"  # Supported values: "wal", "delete"\n'
            "model:\n"
            '  default: "anthropic/claude-sonnet-4"\n'
            '  provider: "auto"\n'
            "fallback_models:\n"
            "  - provider: openai\n"
            "    model: gpt-5\n"
            "tool_loop_guardrails:\n"
            "  warnings_enabled: true\n"
            "  warn_after:\n"
            "    exact_failure: 2\n"
            "    same_tool_failure: 3\n"
            "hosted_rooms:\n"
            "  discussion:\n"
            "    max_rounds: 3\n"
            "agent:\n"
            '  reasoning_effort: "medium"\n'
            "  reasoning_overrides: {}\n"
            "memory:\n"
            "  memory_enabled: true\n"
            "gateway:\n"
            "platform_toolsets:\n"
            "  cli: [hermes-cli]\n"
            "  telegram: [hermes-telegram]\n"
            "delegation:\n"
            "providers:\n"
            "  my-gateway:\n"
            '    base_url: "https://gateway.example.com/v1#v1"\n'
            "    api_key: ${MY_GATEWAY_KEY}\n"
        )
        e, r = scan(self.root, now=NOW)
        self.assertFalse(e.partial)
        self.assertEqual(e.harness, "hermes")
        self.assertEqual(e.version, "v1.1.2")
        self.assertEqual(e.config["tool_loop_guardrails"]["warn_after"]["exact_failure"], 2)
        self.assertEqual(e.config["platform_toolsets"]["cli"], ["hermes-cli"])
        self.assertEqual(e.config["gateway"], {})
        self.assertEqual(e.config["runtime_defaults"], {"reasoning_effort": "medium"})
        self.assertEqual(e.config["providers"]["my-gateway"]["base_url"], "https://gateway.example.com/v1#v1")
        self.assertEqual(r["M6"].status, "PASS")
        self.assertNotIn("M4_DIRECT_KEY", r["M4"].codes)
        self.assertNotIn("M5_SECRET_MODE", r["M5"].codes)
        self.assertIn("Local memory present.", e.notes)
        # Non-placeholder literal or mixed values still trigger secret-mode and direct-key checks.
        (self.root / "config.yaml").write_text(
            "version: v1.1.2\nproviders:\n  gw:\n    api_key: \"${A}real_key\"\n"
        )
        (self.root / "config.yaml").chmod(0o644)
        _, r2 = scan(self.root, now=NOW)
        self.assertIn("M5_SECRET_MODE", r2["M5"].codes)
        self.assertIn("M4_DIRECT_KEY", r2["M4"].codes)

    def test_parser_edge_cases_and_credentials(self):
        # URLs in block lists, quoted commas in flow lists, and exact vs whitespace env refs.
        cfg = self.root / "config.yaml"
        cfg.write_text(
            "version: v1.1.2\n"
            'api_key: "${ROOT_KEY}"\n'
            "endpoints:\n"
            "  - https://example.org/path\n"
            'labels: [one, "two, three"]\n'
            "model:\n"
            '  default: "anthropic/claude-sonnet-4"\n'
            "fallback_model:\n"
            '  provider: "auto"\n'
            '  model: "anthropic/claude-haiku"\n'
        )
        cfg.chmod(0o644)
        (self.root / "not_a_memory.md").write_text("unrelated\n")
        e, r = scan(self.root, now=NOW)
        self.assertFalse(e.partial)
        self.assertEqual(e.config["endpoints"], ["https://example.org/path"])
        self.assertEqual(e.config["labels"], ["one", "two, three"])
        self.assertNotIn("M4_DIRECT_KEY", r["M4"].codes)
        self.assertNotIn("M5_SECRET_MODE", r["M5"].codes)
        self.assertEqual(r["M6"].status, "WARN")
        self.assertIn("M6_SINGLE_VENDOR", r["M6"].codes)
        self.assertNotIn("Local memory present.", e.notes)
        # Whitespace-padded env ref must NOT be treated as an exact env placeholder.
        cfg.write_text('version: v1.1.2\napi_key: " ${ROOT_KEY} "\n')
        cfg.chmod(0o644)
        _, r_ws = scan(self.root, now=NOW)
        self.assertIn("M4_DIRECT_KEY", r_ws["M4"].codes)
        self.assertIn("M5_SECRET_MODE", r_ws["M5"].codes)
        # Duplicate keys and malformed flow collections fail closed (both partial & inventory_partial).
        for bad in (
            "version: v1.1.2\na: 1\na: 2\n",
            "version: v1.1.2\nitems: [one, two\n",
            'version: v1.1.2\nobj: {"a": 1\n',
            "version: v1.1.2\nitems: [a, [b]]\n",
        ):
            cfg.write_text(bad)
            eb, _ = scan(self.root, now=NOW)
            self.assertTrue(eb.partial)
            self.assertTrue(eb.inventory_partial)
            self.assertNotIn("config.yaml", eb.docs)
        # Duplicate TOML section and key fail closed.
        cfg.unlink()
        for bad_toml in (
            'a = "1"\na = "2"\n',
            '[mcp_servers.a]\ncommand = "x"\n[mcp_servers.a]\ncommand = "y"\n',
        ):
            (self.root / "config.toml").write_text(bad_toml)
            et, _ = scan(self.root, now=NOW)
            self.assertTrue(et.partial)
            self.assertTrue(et.inventory_partial)
            self.assertNotIn("config.toml", et.docs)

    def test_sqlite_io_error_sets_inventory_partial(self):
        self.profile()
        db_path = self.root / "state.db"
        with contextlib.closing(sqlite3.connect(db_path)) as db:
            db.execute("CREATE TABLE sessions(id)")
        with patch.object(Path, "open", side_effect=PermissionError("denied")):
            e, _ = scan(self.root, now=NOW)
        self.assertTrue(e.partial)
        self.assertTrue(e.inventory_partial)
        self.assertEqual(e.databases["state.db"][0], "UNKNOWN")
        # Simulated SQLite deadline interruption also propagates to inventory_partial.
        class InterruptedConn:
            def execute(self, *a, **kw):
                raise sqlite3.OperationalError("interrupted")
            def set_progress_handler(self, *a, **kw):
                pass
            def close(self):
                pass
        with patch("agent_health_check.sqlite_safe.sqlite3.connect", return_value=InterruptedConn()):
            status, _, io_err = sqlite_safe.probe_detail(db_path)
            self.assertEqual(status, "UNKNOWN")
            self.assertTrue(io_err)
            ei, _ = scan(self.root, now=NOW)
            self.assertTrue(ei.partial)
            self.assertTrue(ei.inventory_partial)
        # Late-finishing SQLite query crossing deadline also returns io_error=True.
        clock = [0.0]
        real_connect = sqlite3.connect
        class LateConn(sqlite3.Connection):
            def execute(self, q, *a, **kw):
                res = super().execute(q, *a, **kw)
                if q.startswith("SELECT"):
                    clock[0] = 11.0
                return res
        with patch.object(sqlite_safe.time, "monotonic", lambda: clock[0]), \
                patch.object(sqlite_safe.sqlite3, "connect", lambda *a, **kw: real_connect(*a, **kw, factory=LateConn)):
            st, _, late_err = sqlite_safe.probe_detail(db_path, deadline=10.0)
            self.assertEqual(st, "UNKNOWN")
            self.assertTrue(late_err)

    def test_r2_parser_vendor_and_short_read_regressions(self):
        cfg = self.root / "config.yaml"
        # Duplicate inline JSON keys, nested flow list [[1]], and malformed quoted flow item all fail closed.
        for bad in (
            'version: v1.1.2\nobj: {"a": 1, "a": 2}\n',
            "version: v1.1.2\nitems: [[1]]\n",
            'version: v1.1.2\nobj: {"a": [[1]]}\n',
            'version: v1.1.2\nobj: {"a": NaN}\n',
            "version: v1.1.2\nitems: ['one' 'two']\n",
            'version: v1.1.2\nitems: ["one" "two"]\n',
        ):
            cfg.write_text(bad)
            eb, _ = scan(self.root, now=NOW)
            self.assertTrue(eb.partial)
            self.assertTrue(eb.inventory_partial)
            self.assertNotIn("config.yaml", eb.docs)
        # Equivalent depth-16 block and flow lists both accepted; depth-17 both rejected.
        def nested_prefix(n):
            return "version: v1.1.2\n" + "".join("  " * i + f"k{i}:\n" for i in range(n))
        for depth_n, expected_ok in ((16, True), (17, False)):
            cfg.write_text(nested_prefix(depth_n - 1) + "  " * (depth_n - 1) + "leaf: [1, 2]\n")
            ef, _ = scan(self.root, now=NOW)
            self.assertEqual(not ef.partial, expected_ok)
            cfg.write_text(nested_prefix(depth_n - 1) + "  " * (depth_n - 1) + "leaf:\n" + "  " * depth_n + "- 1\n")
            eb, _ = scan(self.root, now=NOW)
            self.assertEqual(not eb.partial, expected_ok)
        # Tick budget enforces per-element ticks on large JSON-style scalar arrays.
        ticks = [0]
        def count_tick():
            ticks[0] += 1
        from agent_health_check.scan import simple_config
        simple_config("arr: [" + ",".join(["1"] * 500) + "]\n", count_tick, fmt="yaml")
        self.assertGreaterEqual(ticks[0], 500)
        ticks[0] = 0
        simple_config("arr = [" + ",".join(["1"] * 500) + "]\n", count_tick, fmt="toml")
        self.assertGreaterEqual(ticks[0], 500)
        # Combined root ${NAME} or empty root api_key + model literal triggers BOTH M4_DIRECT_KEY and M5_SECRET_MODE.
        for root_val in ('"${ROOT_KEY}"', '""'):
            cfg.write_text(f'version: v1.1.2\napi_key: {root_val}\nmodel:\n  api_key: "sk_live_literal"\n')
            cfg.chmod(0o644)
            _, rc = scan(self.root, now=NOW)
            self.assertIn("M4_DIRECT_KEY", rc["M4"].codes)
            self.assertIn("M5_SECRET_MODE", rc["M5"].codes)
        # Root-level "auto" never falsely passes M6.
        cfg.unlink()
        self.put("openclaw.json", version="2026.10.2", provider="auto", model="a/x", fallback_models=["a/y"])
        self.assertNotEqual(scan(self.root, now=NOW)[1]["M6"].status, "PASS")
        self.put("openclaw.json", version="2026.10.2", provider="a", fallback_providers=["auto"])
        self.assertNotEqual(scan(self.root, now=NOW)[1]["M6"].status, "PASS")
        # Duplicate inline JSON key in TOML fails closed.
        (self.root / "openclaw.json").unlink()
        (self.root / "config.toml").write_text('obj = {"a": 1, "a": 2}\n')
        et, _ = scan(self.root, now=NOW)
        self.assertTrue(et.partial)
        self.assertTrue(et.inventory_partial)
        # Ordinary short read sets both partial and inventory_partial.
        (self.root / "config.toml").unlink()
        self.put("openclaw.json", version="2026.10.2")
        real_fdopen = os.fdopen
        class ShortReader:
            def __init__(self, inner):
                self._inner = inner
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return self._inner.__exit__(*a)
            def read(self, n=-1):
                return self._inner.read(1)
        with patch("agent_health_check.scan.os.fdopen", side_effect=lambda fd, mode: ShortReader(real_fdopen(fd, mode))):
            es, _ = scan(self.root, now=NOW)
        self.assertTrue(es.partial)
        self.assertTrue(es.inventory_partial)

    def test_undated_log_preserves_inventory_findings(self):
        self.put("mcp.json")
        self.put("openclaw.json", version="2026.10.2", backup_enabled=False, runtime_defaults={"cache": True})
        self.put("last_known_good.json", success=True, timestamp=NOW - 10, version="2026.10.2",
                 runtime_defaults={"cache": True},
                 mtimes={"openclaw.json": (self.root / "openclaw.json").stat().st_mtime, "mcp.json": 1.0})
        (self.root / "gateway.log").write_text("2026-12-30 gateway ready\nTraceback (most recent call last):\n  File \"x.py\"\n")
        e, r = scan(self.root, now=NOW)
        self.assertTrue(e.partial)
        self.assertFalse(e.inventory_partial)
        self.assertIn("M1_NO_BACKUP", r["M1"].codes)
        self.assertIn("M3_FILES", r["M3"].codes)
        self.assertEqual(r["M2"].status, "UNKNOWN")

    def test_unknown_only_report(self):
        self.assertNotIn("No confirmed risks", invoke("--path", self.root)[1])

    def test_log_cap_preserves_later_files(self):
        names = ["first.log", "second.log", "backup.json"]
        (self.root / names[0]).write_text("2026-12-30 exit 78\n" * 3)
        (self.root / names[1]).write_text("2026-12-30 gateway ready\n")
        self.put(names[2], success=True)
        entries = [(name, (self.root / name).stat()) for name in names]
        with patch("agent_health_check.scan.MAX_LOG_LINES", 2), \
                patch("agent_health_check.scan.entries_by_priority", return_value=entries):
            e, _ = scan(self.root, now=NOW)
        self.assertTrue(e.partial)
        self.assertEqual(len(e.logs), 2)
        self.assertTrue(e.docs["backup.json"]["success"])
        self.assertEqual(e.bytes_read, entries[0][1].st_size + entries[2][1].st_size)

    def test_local_time_and_future_logs(self):
        previous = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "Asia/Singapore"
            time.tzset()
            path = self.root / "gateway.log"
            path.write_text("2026-12-31 19:00:00,000 exit 78\n"
                            "2026-12-31T11:00:00Z gateway ready\n"
                            "2026-12-31T20:05:00+08:00 gateway ready\n")
            e, results = self.profile()
            self.assertFalse(e.partial)
            self.assertEqual([when for when, _ in e.logs], [NOW - 3600, NOW - 3600, NOW])
            self.assertEqual(results["M2"].status, "FAIL")
            self.assertIn("M2_EXIT_78", results["M2"].codes)
            path.write_text("2026-12-31 20:05:01,000 gateway ready\n")
            e, _ = scan(self.root, now=NOW)
            self.assertTrue(e.partial)
            self.assertEqual(e.logs, [])
        finally:
            if previous is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = previous
            time.tzset()

    def test_log_dates_and_missing_times(self):
        path = self.root / "gateway.log"
        path.write_text("[2026-01-01 12:34:56] exit 78\n2026-12-30: gateway ready\n")
        usage = self.root / "usage.jsonl"
        usage.write_text("".join(json.dumps({"time": NOW-i*DAY, "tool": "write"}) + "\n"
                                 for i in range(5)))
        e, r = self.profile()
        self.assertFalse(e.partial)
        self.assertEqual(len(e.logs), 6)
        self.assertEqual(r["M2"].status, "PASS")
        self.assertNotIn("M4_RETRY_STORM", r["M4"].codes)
        path.write_text("exit 78\n[2026-12-30 11:00:00] HTTP 403\n")
        usage.write_text('{"tool":"write"}\n' * 5 + '{"ts":"bad","exit_code":78}\n')
        for file in (path, usage):
            os.utime(file, (NOW, NOW))
        e, r = scan(self.root, now=NOW)
        self.assertTrue(e.partial)
        self.assertEqual(len(e.logs), 1)
        self.assertEqual(r["M2"].codes, ["M2_AUTH"])
        self.assertNotIn("M4_RETRY_STORM", r["M4"].codes)

    def test_cron_and_log_precision(self):
        (self.root / "gateway.log").write_text("2026-12-30 no restart required, 403 items\n" * 3
                                               + "2026-12-30 exit 78\n")
        self.put("cron.json", jobs=[None, {"state": []}, {"next_run": NOW-15*DAY}])
        e, r = self.profile()
        self.assertTrue(e.partial)
        self.assertCountEqual(r["M2"].codes, ["M2_EXIT_78", "M2_OVERDUE"])

    def test_exact_cache_drop(self):
        (self.root / "usage.jsonl").write_text(
            '{"time":"2026-12-29","cache_hit_rate":0.7}\n'
            '{"time":"2026-12-30","cache_hit_rate":0.4}\n')
        self.assertIn("M4_CACHE_DROP", self.profile()[1]["M4"].codes)

    def test_resolved_output_parent_and_share_rollback(self):
        alias = self.out / "tmp"
        alias.symlink_to(self.out)
        self.assertEqual(invoke("--path", self.root, "--write-local", alias / "local.md")[0], 0)
        self.assertEqual((self.out / "local.md").stat().st_mode & 0o777, 0o600)
        existing = self.out / "agent-health-share.md"
        existing.write_text("original")
        self.assertEqual(invoke("--path", self.root, "--share-redacted", alias)[0], 2)
        self.assertFalse((self.out / "agent-health-share.json").exists())
        self.assertEqual(existing.read_text(), "original")

    def test_json_comments_and_trailing_commas(self):
        url = 'https://example.org/中文/*literal*/"//,}\\'
        (self.root / "openclaw.json").write_text(
            '// header\r{"version":"2026.10.2", /* multi\nline */ "url":' + json.dumps(url) +
            ', "gateway":{"auth":false,}, // end\n} // eof')
        for name, field in (("cron.json", '"jobs":[{},]'),
                            ("last_known_good.json", '"success":true,"timestamp":1'),
                            ("skills/a/skill.json", '"permissions":["*",]'),
                            ("skills/b/manifest.json", '"domains":["*", // domain\n]')):
            self.put(name).write_text("/* header */ {" + field + ", /**/ }")
        e, results = scan(self.root, now=NOW)
        self.assertFalse(e.partial)
        self.assertEqual(e.config["url"], url)
        self.assertTrue(e.baseline)
        self.assertEqual(len(e.docs), 5)
        self.assertIn("M7_CUTOVER", results["M7"].codes)
        self.assertCountEqual(results["M5"].codes, ["M5_AUTH_OFF", "M5_SKILL_SCOPE"])

    def test_invalid_json_fails_closed(self):
        for bad in ('{} /*', '{"a":"unfinished', '{"a":1,/*x*/"a":2,}', '{,}',
                    '{"a":[,]}', '{"a":[1,,]}', '{"a":1/**/2}', '{"a":tr/**/ue}',
                    '{"a":NaN,}', '{"a":Infinity,}', '{"a":-Infinity,}', "{'a':1}"):
            with self.subTest(bad=bad):
                (self.root / "openclaw.json").write_text("// comment\n" + bad)
                e, _ = scan(self.root)
                self.assertTrue(e.partial and e.inventory_partial)
                self.assertNotIn("openclaw.json", e.docs)

    def test_json_numeric_overflow(self):
        self.profile()
        (self.root / "cron.json").write_text('{"jobs":[{"next_run":1e999},]}')
        e, _ = scan(self.root)
        self.assertTrue(e.partial and e.inventory_partial)
        self.assertNotIn("cron.json", e.docs)

    def test_json_comment_budget(self):
        for prefix in ("/*", "//", '"'):
            with patch("agent_health_check.model.Evidence.tick", side_effect=[None]*10 + [TimeoutError]) as tick:
                with self.assertRaises(TimeoutError):
                    _strip_json_comments_and_trailing_commas(prefix + "x"*1000, tick)

    def test_jsonl_stays_strict_and_preserves_inventory(self):
        self.profile(backup_enabled=False)
        for row in ('{"ts":1,}', '{"ts":1} // comment', '{"ts":1,"ts":2}', '{"ts":NaN}'):
            (self.root / "usage.jsonl").write_text(row)
            report = json.loads(invoke("--path", self.root, "--format", "json")[1])
            self.assertIs(report["partial"], True)
            self.assertIs(report["inventory_partial"], False)
            self.assertIn("M1_NO_BACKUP", report["finding_codes"])

    def test_machine_outputs_redact_and_keep_share_schema(self):
        secret = "ghp_NEVER_EMIT"
        self.profile(api_key=secret, gateway={"auth": False})
        self.put(f"skills/{secret}/skill.json", domains=[secret])
        (self.root / "events.log").write_text("undated " + secret)
        for fmt in ("json", "sarif"):
            with contextlib.redirect_stderr(io.StringIO()) as preview:
                status, output = invoke("--path", self.root, "--format", fmt,
                                        "--share-redacted", self.out if fmt == "json" else self.root)
            self.assertEqual(status, 0 if fmt == "json" else 2)
            json.loads(output)
            for marker in (secret, str(self.root)):
                self.assertNotIn(marker, output + preview.getvalue())
        shared = json.loads((self.out / "agent-health-share.json").read_text())
        self.assertTrue(validate_share_payload(shared))
        self.assertNotIn("findings", shared)

    def test_json_diagnostic_schema(self):
        status, output = invoke("--demo", "--format", "json")
        self.assertEqual(status, 0)
        report = json.loads(output)
        base = payload(*scan(BROKEN, now=NOW), "unknown")
        self.assertEqual(report["tool_version"], "0.2.0")
        self.assertEqual(report["harness_type"], "openclaw")
        self.assertIs(report.pop("partial"), False)
        self.assertIs(report.pop("inventory_partial"), False)
        findings = report.pop("findings")
        self.assertEqual(report, base)
        self.assertEqual(findings, [
            dict(code=c, module=c.split("_")[0], severity="FAIL" if c in FAILURES else "WARN",
                 action=ACTIONS[c]) for c in base["finding_codes"]])

    def test_sarif_rules_and_results(self):
        status, output = invoke("--demo", "--format", "sarif")
        self.assertEqual(status, 0)
        doc = json.loads(output)
        self.assertEqual(doc["version"], "2.1.0")
        run, = doc["runs"]
        driver = run["tool"]["driver"]
        self.assertTrue(driver["name"])
        self.assertCountEqual([r["id"] for r in driver["rules"]], ACTIONS.keys())
        self.assertEqual([r["ruleId"] for r in run["results"]],
                         payload(*scan(BROKEN, now=NOW), "unknown")["finding_codes"])
        for result in run["results"]:
            code = result["ruleId"]
            self.assertEqual(result["level"], "error" if code in FAILURES else "warning")
            self.assertEqual(result["message"]["text"], ACTIONS[code])
            location, = result["locations"]
            self.assertEqual(location["physicalLocation"]["artifactLocation"], {"uri": "profile"})

    def test_exit_thresholds(self):
        self.assertEqual(invoke("--demo"), invoke("--demo", "--format", "text"))
        for fields, expected in (({}, [0, 0, 0]), ({"proxy": False}, [0, 0, 1]),
                                 ({"auth": False}, [0, 1, 1])):
            self.profile(**fields)
            for fmt in ("text", "json", "sarif"):
                self.assertEqual([invoke("--path", self.root, "--fail-on", policy, "--format", fmt)[0]
                                  for policy in ("never", "fail", "warn")], expected)
        self.assertEqual(invoke("--demo", "--fail-on", "fail", "--write-local", self.root)[0], 2)

    def test_offline_check_catalog(self):
        with patch("agent_health_check.cli.scan", side_effect=AssertionError):
            status, catalog = invoke("--list-checks")
            self.assertEqual(status, 0)
            for i, label in enumerate(LABELS, 1):
                self.assertIn(f"M{i}  {label}", catalog)
            for code, action in ACTIONS.items():
                self.assertIn(f"{code}  {'FAIL' if code in FAILURES else 'WARN'}  {action}", catalog)
            code = "M5_PUBLIC_BIND_0000"
            status, explanation = invoke("--explain", code)
            self.assertEqual(status, 0)
            self.assertIn(code, explanation)
            self.assertIn("FAIL", explanation)
            self.assertIn(ACTIONS[code], explanation)
            self.assertNotIn("M5_AUTH_OFF", explanation)

    def test_invalid_info_and_scan_arguments(self):
        for args in (["--explain", "SECRET"], ["--demo", "--format", "SECRET"],
                     ["--demo", "--fail-on", "SECRET"], ["--demo", "--list-checks"],
                     ["--online-check", "--explain", "M5_PUBLIC_BIND_0000"]):
            with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as exc:
                main(args)
            self.assertEqual(exc.exception.code, 2)
            self.assertNotIn("SECRET", err.getvalue())
