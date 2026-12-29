"""Durable per-file intents and results. No database is created by a preview."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import uuid
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

from . import windows
from .safety import directory_chain, is_link, literal_path, validate_root

INTEGRITY_FAILURES = {"INTEGRITY_ROLLED_BACK", "ROLLBACK_FAILED", "VERIFICATION_FAILED"}
RESTORABLE = ("COMPRESSED", "PENDING", "UNCERTAIN", "RESTORE_FAILED", "ROLLBACK_FAILED",
              "VERIFICATION_FAILED")
_RESTORABLE_MARKS = ",".join("?" for _ in RESTORABLE)
_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
 session_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 game_path TEXT NOT NULL, algorithm TEXT NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS operations (
 session_id TEXT NOT NULL REFERENCES sessions(session_id),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL, game_path TEXT NOT NULL,
 algorithm TEXT NOT NULL, file_path TEXT NOT NULL, file_id TEXT NOT NULL,
 logical_bytes INTEGER NOT NULL, disk_before INTEGER, disk_after INTEGER,
 sha256_before TEXT, sha256_after TEXT, status TEXT NOT NULL, error TEXT,
 restored_at TEXT, restore_error TEXT, PRIMARY KEY(session_id, file_path)
);
"""


def now():
    return datetime.now(UTC).isoformat(timespec="microseconds")


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def default_path():
    base = os.getenv("LOCALAPPDATA") if os.name == "nt" else None
    return (Path(base) if base else Path.home() / ".local/state") / (
        "SafeGameCompressor/.sgc_journal.sqlite3")


def _check_location(path, game=None):
    p = literal_path(path)
    if game is not None and p.is_relative_to(game):
        raise ValueError("Journal must be outside the game directory")
    for d in reversed(p.parents):
        try:
            st = d.lstat()
        except FileNotFoundError:
            break
        if is_link(st) or not stat.S_ISDIR(st.st_mode):
            raise ValueError("Unsafe journal directory")
    for suffix in ("", ".lock", "-journal", "-wal", "-shm"):
        try:
            st = Path(str(p) + suffix).lstat()
        except FileNotFoundError:
            continue
        if is_link(st) or st.st_nlink > 1 or not stat.S_ISREG(st.st_mode):
            raise ValueError("Unsafe journal file")
    if game is not None and p.resolve().is_relative_to(game.resolve()):
        raise ValueError("Journal must be outside the game directory")
    return p


@contextmanager
def _lock(path):
    """Advisory single-writer lock across CLI processes and HTTP threads."""
    with open(str(path) + ".lock", "a+b") as guard:
        guard.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(guard.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise OSError("Another journal operation is running") from exc
        yield  # closing the descriptor releases the lock


class Journal:
    def __init__(self, path=None):
        self.path = literal_path(default_path() if path is None else path)

    @contextmanager
    def writer(self, root):
        _check_location(self.path, root)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory_chain(self.path.parent, private=True)
        with _lock(self.path), closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.executescript(_SCHEMA)
            db.row_factory = sqlite3.Row
            self._reconcile(db)
            yield db

    @staticmethod
    def _reconcile(db):
        """Only run under the writer lock, before starting any new work."""
        sessions = db.execute(
            f"SELECT session_id FROM sessions WHERE status='RUNNING' "
            f"OR (status='RESTORED' AND EXISTS (SELECT 1 FROM operations o "
            f"WHERE o.session_id=sessions.session_id AND o.status IN ({_RESTORABLE_MARKS})))",
            RESTORABLE,
        ).fetchall()
        with db:
            for (sid,) in sessions:
                states = {r[0] for r in db.execute(
                    "SELECT DISTINCT status FROM operations WHERE session_id=?", (sid,))}
                if states & {"RESTORED", "RESTORE_FAILED"}:
                    status = "PARTIAL_RESTORE" if states.intersection(RESTORABLE) else "RESTORED"
                elif states & INTEGRITY_FAILURES:
                    status = "INTEGRITY_ALERT"
                else:
                    # No durable end marker: even all-success rows may be an incomplete plan.
                    status = "INTERRUPTED"
                db.execute("UPDATE sessions SET updated_at=?, status=? WHERE session_id=?",
                           (now(), status, sid))

    @contextmanager
    def reader(self):
        _check_location(self.path)
        if not self.path.exists():
            yield None
            return
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            yield db

    def list_sessions(self):
        with self.reader() as db:
            if db is None:
                return []
            rows = db.execute(f"""
                SELECT s.*, COUNT(o.file_path) AS files,
                 COALESCE(SUM(o.status IN ({_RESTORABLE_MARKS})),0) AS restorable,
                 COALESCE(SUM(o.status='RESTORED'),0) AS restored,
                 COALESCE(SUM(o.error IS NOT NULL OR o.restore_error IS NOT NULL),0) AS issues,
                 COALESCE(SUM(CASE WHEN o.status='COMPRESSED'
                    THEN o.disk_before-o.disk_after ELSE 0 END),0) AS saved_bytes
                FROM sessions s LEFT JOIN operations o USING(session_id)
                GROUP BY s.session_id ORDER BY s.created_at DESC""", RESTORABLE)
            return [dict(r) for r in rows]

    def details(self, session_id, db=None):
        if db is None:
            with self.reader() as conn:
                if conn is None:
                    raise ValueError("Unknown session")
                return self.details(session_id, conn)
        session = db.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
        if session is None:
            raise ValueError("Unknown session")
        rows = db.execute("SELECT * FROM operations WHERE session_id=? ORDER BY rowid", (session_id,))
        return {**dict(session), "operations": [dict(row) for row in rows]}

    def export_json(self, session_id=None):
        data = (self.details(session_id) if session_id is not None else
                [self.details(s["session_id"]) for s in self.list_sessions()])
        return json.dumps(data, ensure_ascii=False, indent=2)

    @staticmethod
    def start(db, root, algorithm):
        sid = uuid.uuid4().hex
        ts = now()
        with db:
            db.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
                       (sid, ts, ts, str(root), algorithm, "RUNNING"))
        return sid

    @staticmethod
    def finish(db, sid, status):
        with db:
            if status == "RESTORED":
                if db.execute(f"""SELECT 1 FROM operations WHERE session_id=?
                                  AND status IN ({_RESTORABLE_MARKS}) LIMIT 1""",
                              (sid, *RESTORABLE)).fetchone():
                    status = "PARTIAL_RESTORE"
            cur = db.execute("UPDATE sessions SET updated_at=?, status=? WHERE session_id=?",
                             (now(), status, sid))
            if cur.rowcount != 1:
                raise ValueError("Unknown session")

    @staticmethod
    def begin_file(db, sid, p, file_id, size, before, sha, *, failure=None):
        ts = now()
        with db:
            cur = db.execute("""INSERT INTO operations
                (session_id,created_at,updated_at,game_path,algorithm,file_path,file_id,
                 logical_bytes,disk_before,sha256_before,status,error)
                SELECT session_id,?,?,game_path,algorithm,?,?,?,?,?,?,?
                FROM sessions WHERE session_id=?""", (ts, ts, str(p), file_id, size, before, sha,
                                               "PENDING" if failure is None else "FAILED", failure, sid))
            if cur.rowcount != 1:
                raise ValueError("Unknown session")

    @staticmethod
    def result(db, sid, p, status, after=None, sha=None, error=None):
        with db:
            cur = db.execute("""UPDATE operations SET updated_at=?,status=?,disk_after=?,sha256_after=?,
                       error=? WHERE session_id=? AND file_path=?""",
                             (now(), status, after, sha, error, sid, str(p)))
            if cur.rowcount != 1:
                raise ValueError("Unknown journal operation")


def list_sessions(journal_path=None):
    return Journal(journal_path).list_sessions()


def restore_session(session_id, runner=None, *, dry_run=True, journal_path=None):
    """Restore eligible entries. Never reconstruct or replace application data."""
    if type(dry_run) is not bool:
        raise ValueError("dry_run must be boolean")
    journal = Journal(journal_path)
    info = journal.details(session_id)
    targets = [r for r in info["operations"] if r["status"] in RESTORABLE]
    report = {"session_id": session_id, "dry_run": dry_run, "planned": len(targets),
                  "restored": 0, "failed": 0, "errors": [], "files": [r["file_path"] for r in targets]}
    if dry_run:
        return report
    if not targets:
        # A crash may leave the final restore row committed without its summary.
        restored = any(r["status"] == "RESTORED" for r in info["operations"])
        if info["status"] == "RUNNING" or (restored and info["status"] != "RESTORED"):
            with journal.writer(validate_root(info["game_path"])) as db:
                if restored and info == journal.details(session_id, db):
                    journal.finish(db, session_id, "RESTORED")
        return report
    root = validate_root(info["game_path"])
    if runner is None:
        windows.require_ntfs(root)
    with journal.writer(root) as db:
        current = journal.details(session_id, db)
        # Reconciliation may have changed only the summary and its timestamp.
        if any(info[k] != current[k] for k in ("game_path", "algorithm", "created_at", "operations")):
            raise ValueError("Session changed during restore. Refresh the preview.")
        # Record restore intent so a crash cannot leave an old clean summary behind.
        journal.finish(db, session_id, "RUNNING")
        for row in targets:
            path = row["file_path"]
            error = None
            try:
                if row["game_path"] != str(root) or not Path(path).is_absolute():
                    raise ValueError("Journal path mismatch")
                if row["status"] == "VERIFICATION_FAILED" and not row["sha256_before"]:
                    raise ValueError("Missing original SHA-256; cannot verify restore")
                windows.restore_one(root, path, row["file_id"], runner)
                if row["sha256_before"]:
                    try:
                        restored_hash = digest(path)
                    except (OSError, ValueError) as exc:
                        raise OSError(f"Restore SHA-256 verification failed: {exc}") from exc
                    if restored_hash != row["sha256_before"]:
                        raise OSError("Integrity alert after restore. Verify game data in the launcher.")
                ts = now()
                with db:
                    cur = db.execute("""UPDATE operations SET updated_at=?,status=?,restored_at=?,restore_error=?
                        WHERE session_id=? AND file_path=?""",
                                     (ts, "RESTORED", ts, None, session_id, path))
                    if cur.rowcount != 1:
                        raise OSError("Journal restore update affected unexpected row count.")
            except (ValueError, OSError) as exc:
                error = str(exc) or type(exc).__name__
                report["failed"] += 1
                report["errors"].append({"file_path": path, "error": error})
                ts = now()
                with db:
                    db.execute("""UPDATE operations SET updated_at=?,status=?,restored_at=?,restore_error=?
                        WHERE session_id=? AND file_path=?""",
                               (ts, "VERIFICATION_FAILED" if row["status"] == "VERIFICATION_FAILED"
                                else "RESTORE_FAILED", None, error, session_id, path))
            else:
                report["restored"] += 1
        journal.finish(db, session_id, "PARTIAL_RESTORE" if report["failed"] else "RESTORED")
    return report
