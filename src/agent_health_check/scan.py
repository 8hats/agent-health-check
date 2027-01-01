"""Collect bounded evidence without executing any target code."""
import io
import json
import math
import os
from pathlib import Path
import re
import stat
import time

from .model import Evidence, ScanBounds, HARNESSES, timestamp, Result
from .sqlite_safe import probe_detail
from .profiles import normalize
from .checks import (m1_backup_restore, m2_runtime_cron_auth, m3_drift,
                     m4_spend_cache, m5_security_skills, m6_vendor_lock, m7_portability)

MODULES = (m1_backup_restore, m2_runtime_cron_auth, m3_drift, m4_spend_cache,
           m5_security_skills, m6_vendor_lock, m7_portability)
PROFILES = {h + ".json": h for h in HARNESSES[:-1]}
PROFILES.update({"config.yaml": "hermes", "config.toml": "codex", "settings.json": "claude_code"})
CONFIGS = (*PROFILES, "config.json", "config.yml")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


MAX_YAML_DEPTH = 16
YAML_KEY = re.compile(r'([\w.-]+):(?:\s+(.*))?$')


def _strip_comment(line, require_space_before_hash):
    in_single = in_double = escaped = False
    for i, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (not require_space_before_hash or i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
    if in_single or in_double:
        raise ValueError("Unterminated quote")
    return line.rstrip()


def _strip_json_comments_and_trailing_commas(text, tick):
    """Mask comments and trailing commas without joining adjacent tokens."""
    tick()
    out = io.StringIO(text)
    quoted = escaped = False
    previous = None
    comma = None
    i = 0
    while i < len(text):
        tick()
        ch = text[i]
        if quoted:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quoted = False
        elif ch == "/" and text.startswith("//", i):
            start = i
            while i < len(text) and text[i] not in "\r\n":
                tick()
                i += 1
            out.seek(start)
            out.write(" " * (i - start))
            continue
        elif ch == "/" and text.startswith("/*", i):
            start = i
            i += 2
            while not text.startswith("*/", i):
                tick()
                if i == len(text):
                    raise ValueError("Unterminated JSON comment")
                i += 1
            i += 2
            out.seek(start)
            out.write(" " * (i - start))
            continue
        elif ch not in " \t\r\n":
            if ch in "]}" and comma is not None:
                out.seek(comma)
                out.write(" ")
            # Never repair empty elements such as [,] or [1,,].
            comma = i if ch == "," and previous not in (None, "[", "{", ",") else None
            quoted = ch == '"'
            previous = ch
        i += 1
    if quoted:
        raise ValueError("Unterminated JSON string")
    return out.getvalue()


def _strict_json_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("Duplicate JSON key")
        out[k] = v
    return out


def _reject_json_constant(token):
    raise ValueError(f"Non-standard JSON constant: {token}")


def _finite_float(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("Non-finite JSON number")
    return value


def _json_loads_strict(text):
    return json.loads(text, object_pairs_hook=_strict_json_pairs,
                      parse_constant=_reject_json_constant, parse_float=_finite_float)


def _check_depth(obj, depth, tick):
    stack = [(obj, depth)]
    while stack:
        tick()
        node, level = stack.pop()
        if level > MAX_YAML_DEPTH:
            raise ValueError("Nesting too deep")
        if isinstance(node, dict):
            for v in node.values():
                tick()
                if isinstance(v, (dict, list)):
                    stack.append((v, level + 1))
        elif isinstance(node, list):
            for v in node:
                tick()
                if isinstance(v, (dict, list)):
                    stack.append((v, level + 1))


def _parse_single_quoted(value):
    out = []
    i = 1
    end = len(value)
    while i < end:
        ch = value[i]
        if ch == "'":
            if i + 1 < end and value[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            if i == end - 1:
                return "".join(out)
            raise ValueError("Malformed single-quoted string")
        out.append(ch)
        i += 1
    raise ValueError("Unterminated single-quoted string")


def _split_flow_items(inner, tick):
    items = []
    buf = []
    in_single = in_double = escaped = False
    for ch in inner:
        tick()
        if in_double:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
        else:
            if ch in "[]{}":
                raise ValueError("Unsupported nested flow collection")
            if ch == '"':
                in_double = True
                buf.append(ch)
            elif ch == "'":
                in_single = True
                buf.append(ch)
            elif ch == ",":
                part = "".join(buf).strip()
                if not part:
                    raise ValueError("Empty flow sequence item")
                items.append(part)
                buf = []
            else:
                buf.append(ch)
    if in_single or in_double:
        raise ValueError("Unterminated quote in flow sequence")
    tail = "".join(buf).strip()
    if not tail:
        raise ValueError("Trailing comma in flow sequence")
    items.append(tail)
    return items


def _parse_yaml_scalar(value, depth, tick):
    tick()
    value = value.strip()
    if not value:
        return None
    if value[0] in ("&", "*", "!", "|", ">") or value in ("---", "..."):
        raise ValueError("Unsupported YAML construct")
    if value[0] == "'":
        return _parse_single_quoted(value)
    if value[0] == '"':
        parsed = _json_loads_strict(value)
        if not isinstance(parsed, str):
            raise ValueError("Malformed double-quoted string")
        return parsed
    if value[0] in "[{" or (value[-1] == "]" and "[" not in value) or (value[-1] == "}" and "{" not in value):
        if value.startswith("[") and value.endswith("]"):
            if depth > MAX_YAML_DEPTH:
                raise ValueError("YAML nesting too deep")
            inner = value[1:-1].strip()
            if not inner:
                return []
            try:
                parsed = _json_loads_strict(value)
                if isinstance(parsed, list):
                    if any(isinstance(x, (list, dict)) for x in parsed):
                        raise ValueError("Unsupported nested flow collection")
                    _check_depth(parsed, depth, tick)
                    return parsed
            except ValueError as exc:
                if "Unsupported nested flow" in str(exc) or "Nesting too deep" in str(exc) or "Duplicate JSON" in str(exc):
                    raise
            return [_parse_yaml_scalar(part, depth + 1, tick) for part in _split_flow_items(inner, tick)]
        if value.startswith("{") and value.endswith("}"):
            parsed = _json_loads_strict(value)
            if not isinstance(parsed, dict):
                raise ValueError("Invalid flow mapping")
            if any(isinstance(v, (list, dict)) for v in parsed.values()):
                raise ValueError("Unsupported nested flow collection")
            _check_depth(parsed, depth, tick)
            return parsed
        raise ValueError("Malformed flow collection")
    low = value.lower()
    if low in ("null", "~"):
        return None
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    try:
        parsed = _json_loads_strict(value)
        if isinstance(parsed, (dict, list)):
            _check_depth(parsed, depth, tick)
        return parsed
    except ValueError:
        return value


def _parse_toml(text, tick):
    data = {}
    section = None
    for raw in io.StringIO(text):
        tick()
        line = _strip_comment(raw, require_space_before_hash=False).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            if line.startswith("[["):
                raise ValueError("Unsupported TOML array table")
            section = line[1:-1].strip()
            if not section or section in data:
                raise ValueError("Invalid or duplicate TOML section")
            data[section] = {}
            continue
        match = re.fullmatch(r'([\w.-]+)\s*=\s*(.+)', line)
        if not match:
            raise ValueError("Unsupported TOML line")
        key, value = match.groups()
        try:
            parsed = _json_loads_strict(value)
            if isinstance(parsed, (dict, list)):
                _check_depth(parsed, 1, tick)
        except ValueError as exc:
            if "Duplicate JSON" in str(exc) or "Nesting too deep" in str(exc):
                raise
            if value.startswith("'"):
                parsed = _parse_single_quoted(value)
            else:
                raise ValueError("Unsupported TOML value")
        target = data[section] if section else data
        if key in target:
            raise ValueError("Duplicate TOML key")
        target[key] = parsed
    return data


def _parse_yaml(text, tick):
    """Bounded pure-stdlib YAML subset covering nested Hermes configs."""
    lines = []
    for raw in io.StringIO(text):
        tick()
        stripped = _strip_comment(raw, require_space_before_hash=True)
        if not stripped.strip():
            continue
        if "\t" in stripped[:len(stripped) - len(stripped.lstrip(" \t"))]:
            raise ValueError("Tabs in YAML indentation")
        indent = len(stripped) - len(stripped.lstrip(" "))
        content = stripped[indent:]
        if content in ("---", "..."):
            raise ValueError("Unsupported multi-document YAML")
        lines.append((indent, content))

    def parse_block(idx, min_indent, depth):
        if depth > MAX_YAML_DEPTH:
            raise ValueError("YAML nesting too deep")
        if idx >= len(lines) or lines[idx][0] < min_indent:
            return {}, idx
        base_indent = lines[idx][0]
        if lines[idx][1] == "-" or lines[idx][1].startswith("- "):
            return parse_seq(idx, base_indent, depth)
        return parse_map(idx, base_indent, depth)

    def parse_seq(idx, base_indent, depth):
        items = []
        while idx < len(lines):
            tick()
            indent, content = lines[idx]
            if indent < base_indent:
                break
            if indent != base_indent or not (content == "-" or content.startswith("- ")):
                raise ValueError("Malformed YAML sequence")
            rest = content[1:].lstrip(" ")
            idx += 1
            if not rest:
                if idx < len(lines) and lines[idx][0] > base_indent:
                    val, idx = parse_block(idx, base_indent + 1, depth + 1)
                else:
                    val = None
                items.append(val)
            else:
                m = YAML_KEY.fullmatch(rest)
                if m:
                    key, val_str = m.groups()
                    item = {}
                    item_indent = base_indent + 2
                    if val_str:
                        item[key] = _parse_yaml_scalar(val_str, depth + 1, tick)
                    elif idx < len(lines) and lines[idx][0] > item_indent:
                        item[key], idx = parse_block(idx, item_indent + 1, depth + 1)
                    else:
                        item[key] = {}
                    if idx < len(lines) and lines[idx][0] > base_indent:
                        extra, idx = parse_map(idx, lines[idx][0], depth + 1)
                        if any(k in item for k in extra):
                            raise ValueError("Duplicate YAML key")
                        item.update(extra)
                    items.append(item)
                else:
                    items.append(_parse_yaml_scalar(rest, depth + 1, tick))
        return items, idx

    def parse_map(idx, base_indent, depth):
        result = {}
        while idx < len(lines):
            tick()
            indent, content = lines[idx]
            if indent < base_indent:
                break
            if indent != base_indent:
                raise ValueError("Unexpected YAML indentation")
            m = YAML_KEY.fullmatch(content)
            if not m:
                raise ValueError("Unsupported YAML mapping line")
            key, val_str = m.groups()
            if key in result:
                raise ValueError("Duplicate YAML key")
            idx += 1
            if val_str:
                result[key] = _parse_yaml_scalar(val_str, depth + 1, tick)
            elif idx < len(lines) and lines[idx][0] > base_indent:
                result[key], idx = parse_block(idx, base_indent + 1, depth + 1)
            else:
                result[key] = {}
        return result, idx

    parsed, end_idx = parse_block(0, 0, 0)
    if end_idx != len(lines) or not isinstance(parsed, dict):
        raise ValueError("Expected YAML mapping at root")
    return parsed


def simple_config(text, tick, fmt="auto"):
    """Bounded parser for YAML (nested Hermes configs) and TOML (Codex configs)."""
    if fmt == "toml":
        return _parse_toml(text, tick)
    if fmt == "yaml":
        return _parse_yaml(text, tick)
    for raw in io.StringIO(text):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") or re.match(r'^[\w.-]+\s*=', stripped):
            return _parse_toml(text, tick)
        break
    return _parse_yaml(text, tick)


MAX_LOG_LINES = 100_000
LOG_DATE = re.compile(
    r"^\s*\[?(\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:[.,]\d+)?)?"
    r"(?:Z|[+-]\d\d:?\d\d)?)?)(?=\]|:|\s|$)"
)


def collect(e, path, parent, info):
    name = path.name.lower()
    e.files[str(path)] = info
    database = path.suffix in (".db", ".sqlite", ".sqlite3")
    log = path.suffix in (".log", ".jsonl")
    if log and e.log_count >= MAX_LOG_LINES:
        return
    if log and path.suffix == ".jsonl" and any(part in path.parts for part in ("sessions", "projects", "transcripts")):
        return
    if not (database or log or name in CONFIGS or name in (".env", "skill.md") or str(path).lower() == "version"
            or path.suffix == ".json"):
        return
    if info.st_size > e.bounds.max_file_size_bytes or e.bytes_read + info.st_size > 32 * 1024 * 1024:
        e.partial = e.inventory_partial = True
        return
    if database:
        e.bytes_read += info.st_size
        status, note, io_error = probe_detail(e.root / path, e.deadline, e.bounds.max_file_size_bytes)
        e.databases[str(path)] = (status, note)
        if io_error:
            e.partial = e.inventory_partial = True
        return
    fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        if not os.path.samestat(info, os.fstat(fd)):
            raise ValueError
        raw = stream.read(info.st_size)
    if len(raw) != info.st_size:
        raise OSError("Short read")
    e.bytes_read += len(raw)
    text = raw.decode("utf-8")
    if log:
        for line in io.StringIO(text):
            if e.log_count >= MAX_LOG_LINES:
                return
            e.tick()
            if not line.strip():
                continue
            e.log_count += 1
            if e.log_count == MAX_LOG_LINES:
                e.partial = True
            if path.suffix == ".jsonl":
                try:
                    row = _json_loads_strict(line)
                except (ValueError, RecursionError):
                    e.partial = True
                    continue
                if not isinstance(row, dict):
                    e.partial = True
                    continue
                when = timestamp(row.get("timestamp", row.get("ts", row.get("time"))))
            else:
                row = {"message": line}
                match = LOG_DATE.match(line)
                when = timestamp(match[1].replace(",", ".") if match else None)
            if not math.isfinite(when) or when > e.now + 300:
                e.partial = True
                continue
            when = min(when, e.now)
            if e.recent(when):
                e.logs.append((when, row))
    elif name == ".env":
        host = re.search(r"(?m)^OLLAMA_HOST=([^\n]+)", text)
        if host:
            e.docs[".env"] = {"OLLAMA_HOST": host[1].strip()}
        e.direct_key |= bool(re.search(r"(?mi)^[ \t]*(?:export[ \t]+)?\w*API_KEY[ \t]*=[ \t]*[^\s#]", text))
    elif name == "version" and len(path.parts) == 1:
        e.version = text.strip()
    elif name == "skill.md":
        if text.startswith("---"):
            e.docs[str(path)] = simple_config(text.split("---", 2)[1], e.tick, fmt="yaml")
    else:
        if path.suffix == ".json":
            obj = _json_loads_strict(_strip_json_comments_and_trailing_commas(text, e.tick))
            e.tick()
        elif path.suffix == ".toml":
            obj = simple_config(text, e.tick, fmt="toml")
        else:
            obj = simple_config(text, e.tick, fmt="yaml")
        if not isinstance(obj, dict):
            raise ValueError
        e.docs[str(path)] = obj


def entries_by_priority(fd, base):
    # Probe a fixed set of names before streaming even a very large root.
    priority = (*CONFIGS, "VERSION", "version", ".env", "last_known_good.json") if not base.parts else ()
    for name in priority:
        try:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        except OSError:
            info = None
        yield name, info
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name in priority:
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                info = None
            yield entry.name, info


def walk(e):
    count = 0
    stack = [Path(".")]
    while stack:
        e.tick()
        base = stack.pop()
        fd = os.open(e.root, DIR_FLAGS)
        try:
            for part in base.parts:
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child
            for name, info in entries_by_priority(fd, base):
                e.tick()
                count += 1
                if count > e.bounds.max_files:
                    e.partial = e.inventory_partial = True
                    return
                path = base / name
                if info is None:
                    e.partial = e.inventory_partial = True
                elif stat.S_ISDIR(info.st_mode):
                    stack.append(path)
                elif stat.S_ISREG(info.st_mode):
                    try:
                        collect(e, path, fd, info)
                    except TimeoutError:
                        raise
                    except (OSError, ValueError, RecursionError, OverflowError):
                        e.partial = e.inventory_partial = True
                else:
                    e.partial = e.inventory_partial = True
        except TimeoutError:
            raise
        except OSError:
            e.partial = e.inventory_partial = True
        finally:
            os.close(fd)


def identify(e):
    if sum(name in e.docs for name in CONFIGS) > 1:
        e.notes.append("UNKNOWN format. Select a directory with one root profile.")
        return False
    for name in CONFIGS:
        if name in e.docs:
            e.config = e.docs[name]
            h = e.config.get("harness", PROFILES.get(name, e.root.name.lstrip(".")))
            if h in HARNESSES:
                e.harness = h
            break
    if not e.config and e.root.name in (".ollama", ".openrouter") and ".env" in e.files:
        e.harness = e.root.name[1:]
        e.config = e.docs.get(".env", {})
    normalize(e)
    meta = e.config.get("meta")
    version = e.config.get("version", e.version)
    if not version and isinstance(meta, dict):
        e.notes.append("UNKNOWN installed version. Config edit version alone is insufficient.")
    e.version = version if isinstance(version, str) else ""
    pattern = {"openclaw": r"2026\.(10|11|12)\.\d{1,6}",
               "hermes": r"v?1\.[01]\.\d{1,6}"}.get(e.harness)
    e.full = bool(pattern and re.fullmatch(pattern, e.version))
    if e.harness == "openclaw":
        e.below_fix = m5_security_skills.advisories(e)
    if e.full:
        snapshot = e.docs.get("last_known_good.json", {})
        if snapshot and 0 < timestamp(snapshot.get("timestamp")) <= e.now and snapshot.get("success") is True:
            e.baseline = snapshot
    elif pattern or e.harness == "unknown":
        e.notes.append("UNKNOWN format or version. Supply a supported local profile.")
        return False
    return True


def scan(root, bounds=ScanBounds(), now=None):
    e = Evidence(Path(root).absolute(), bounds, time.time() if now is None else now,
                 time.monotonic() + bounds.timeout_sec)
    results = {f"M{i}": Result() for i in range(1, 8)}
    try:
        if e.root.is_symlink():
            raise ValueError
        e.root = e.root.resolve(strict=True)
        walk(e)
        e.tick()
    except (OSError, ValueError, RuntimeError):
        e.partial = e.inventory_partial = True

    # The collection deadline must not prevent analysis of bounded evidence.
    if identify(e):
        for key, module in zip(results, MODULES):
            try:
                results[key] = module.check(e)
            except (ValueError, TypeError, AttributeError, KeyError, OverflowError, RecursionError):
                e.notes.append(key + " UNKNOWN. Check input field types.")
    if e.below_fix:
        results["M5"].codes.append("M5_CVE_BELOW_FIX")
    if e.partial:
        for result in results.values():
            result.passed = False
        e.notes.append("UNKNOWN incomplete scan. Check permissions, formats, links and scan limits.")
    return e, results
