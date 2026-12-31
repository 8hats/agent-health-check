"""Read only rollback-journal databases. WAL readers can create shared memory."""
import os
from pathlib import Path
import sqlite3
import time

UNKNOWN = ("UNKNOWN", "Retry with an unlocked, intact rollback-mode snapshot.")


def probe_detail(path, deadline=float("inf"), limit=10 * 1024 * 1024):
    path = Path(path)
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            return (*UNKNOWN, False)
        if any(os.path.lexists(str(path) + ext) for ext in ("-wal", "-shm", "-journal")):
            return (*UNKNOWN, False)
        with path.open("rb") as stream:
            header = stream.read(20)
        if header != b"SQLite format 3\x00" + header[16:18] + b"\x01\x01":
            return (*UNKNOWN, False)
        if deadline - time.monotonic() < 1.1:
            return (*UNKNOWN, True)
        uri = path.absolute().as_uri()[5:]
        db = sqlite3.connect(f"file:{uri}?mode=ro", uri=True, timeout=1.0)
        try:
            db.execute("PRAGMA query_only = ON;")
            db.execute("PRAGMA busy_timeout = 1000;")
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA temp_store = MEMORY")
            db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 500)
            if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                return (*UNKNOWN, False)
            tables = db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' "
                                "AND name IN ('sessions','messages') LIMIT 1").fetchone()
            if time.monotonic() >= deadline:
                return (*UNKNOWN, True)
            return ("PASS", "SQLite sessions readable", False) if tables else (*UNKNOWN, False)
        finally:
            db.close()
    except OSError:
        return (*UNKNOWN, True)
    except sqlite3.OperationalError as exc:
        interrupted = "interrupt" in str(exc).lower() or time.monotonic() >= deadline
        return (*UNKNOWN, interrupted)
    except (sqlite3.Error, ValueError):
        return (*UNKNOWN, False)


def probe(path, deadline=float("inf"), limit=10 * 1024 * 1024):
    return probe_detail(path, deadline, limit)[:2]
