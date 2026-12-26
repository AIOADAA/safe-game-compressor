"""Read-only planning and serialized, journaled compression."""
from __future__ import annotations

import hashlib
import os
import stat
from collections import deque
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from . import windows
from .journal import Journal, digest
from .safety import (
    DEFAULT_MIN_SIZE,
    HIDDEN,
    Category,
    attrs,
    checked_size,
    classify_file,
    is_link,
    is_system_path,
    literal_path,
    validate_root,
)

# Illustrative percentages of logical bytes saved, not observed game benchmarks.
SAVINGS = {
    ".uasset": 15, ".umap": 18, ".upk": 12, ".raw": 25, ".bmp": 35, ".wav": 18,
    ".tga": 30, ".xml": 55, ".json": 50, ".log": 60, ".txt": 45, ".pak": 3,
}
DIRECTSTORAGE = {"dstorage.dll", "dstoragecore.dll"}
WARNING = "DirectStorage detected. Prefer SKIP. If proceeding, use XPRESS16K instead of LZX."


class IntegrityError(RuntimeError):
    def __init__(self, report):
        self.report = report
        super().__init__(report["errors"][-1]["error"])


@dataclass(frozen=True, slots=True)
class Candidate:
    path: Path
    file_id: str
    size: int
    mtime: int


def estimate_savings(path, logical_bytes, algorithm="xpress16k"):
    if algorithm not in windows.ALGORITHMS:
        raise ValueError("Unsupported algorithm")
    rate = SAVINGS.get(Path(path).suffix.casefold(), 8)
    factor = 100 if algorithm == "lzx" else 80
    return checked_size(logical_bytes, "logical_bytes") * rate * factor // 10000


def _cancelled(flag):
    if flag is None:
        return False
    return flag() if callable(flag) else flag.is_set()


def _emit(callback, **event):
    if callback is not None:
        callback(event)


MAX_DIR_ENTRIES = 50_000
MAX_SCAN_ENTRIES = 200_000


def _plan(path, algorithm, min_size_bytes, max_files, progress, cancel, preview_limit,
          *, max_dir_entries=MAX_DIR_ENTRIES, max_scan_entries=MAX_SCAN_ENTRIES):
    if algorithm not in windows.ALGORITHMS:
        raise ValueError("Choose xpress16k or lzx")
    checked_size(min_size_bytes)
    checked_size(preview_limit, "preview_limit")
    if max_files is not None:
        checked_size(max_files, "max_files")
    root = validate_root(path)
    counts = {c.value: {"count": 0, "bytes": 0} for c in Category}
    plan, errors, selected, other = [], [], [], []
    pending = deque([(root, False)])
    fingerprint = hashlib.sha256()
    direct = False
    total = logical = eligible_savings = planned_savings = planned_bytes = 0
    seen_entries = 0
    cancelled = False
    budget_exhausted = False
    while pending and not budget_exhausted:
        folder, inherited_hidden = pending.popleft()
        if _cancelled(cancel):
            cancelled = True
            break
        try:
            if is_link(folder.lstat()):
                raise ValueError("Folder became a link")
            raw_names = []
            with os.scandir(folder) as entries:
                for entry in entries:
                    if _cancelled(cancel):
                        cancelled = True
                        break
                    seen_entries += 1
                    if len(raw_names) >= max_dir_entries:
                        errors.append(f"{folder}: directory entry budget exceeded ({max_dir_entries})")
                        break
                    if seen_entries > max_scan_entries:
                        errors.append(f"{folder}: total scan entry budget exceeded ({max_scan_entries})")
                        budget_exhausted = True
                        break
                    raw_names.append(entry.name)
            if cancelled or budget_exhausted:
                break
            names = sorted(raw_names, key=lambda s: (s.casefold(), s))
        except (OSError, ValueError) as exc:
            errors.append(f"{folder}: {exc}")
            continue
        for name in names:
            if _cancelled(cancel):
                cancelled = True
                break
            p = folder / name
            try:
                literal_path(p)
                s = p.lstat()
            except (OSError, ValueError) as exc:
                errors.append(f"{p}: {exc}")
                continue
            linked = is_link(s)
            # A DLL name alone is a reason for caution, even if we cannot follow it.
            if name.casefold() in DIRECTSTORAGE and not stat.S_ISDIR(s.st_mode):
                direct = True
            hidden = inherited_hidden or name.startswith(".") or bool(attrs(s) & HIDDEN)
            if stat.S_ISDIR(s.st_mode) and not linked:
                if is_system_path(p):
                    category = Category.SKIP_SYSTEM_OR_HIDDEN
                else:
                    pending.append((p, hidden))
                    continue
            elif linked:
                category = Category.SKIP_LINK
            else:
                category = (Category.SKIP_SYSTEM_OR_HIDDEN if hidden else
                            classify_file(p, min_size_bytes, root=root, _walk_stat=s))
            size = s.st_size if stat.S_ISREG(s.st_mode) and not linked else 0
            counts[category.value]["count"] += 1
            counts[category.value]["bytes"] += size
            logical += size
            total += 1
            saving = 0
            chosen = False
            if category == Category.COMPRESS:
                saving = estimate_savings(p, size, algorithm)
                eligible_savings += saving
                if max_files is None or len(plan) < max_files:
                    chosen = True
                    item = Candidate(p, windows.identity(s), size, s.st_mtime_ns)
                    plan.append(item)
                    fingerprint.update(repr(item).encode("utf-8", "surrogatepass"))
                    planned_savings += saving
                    planned_bytes += size
            rows = selected if chosen else other
            if len(rows) < preview_limit:
                rows.append({"path": str(p.relative_to(root)), "category": category.value,
                                 "logical_bytes": size, "estimated_savings_bytes": saving,
                                 "selected": chosen})
            if total % 200 == 0:
                _emit(progress, phase="analysis", scanned=total, eligible=len(plan))
        if cancelled:
            break
    _emit(progress, phase="analysis", scanned=total, eligible=len(plan))
    fingerprint.update(repr((str(root), algorithm, min_size_bytes, max_files, direct,
                             total, logical, counts, errors)).encode("utf-8", "surrogatepass"))
    report = {
        "game_path": str(root), "algorithm": algorithm, "min_size_bytes": min_size_bytes,
        "max_files": max_files, "dry_run": True, "total_files": total, "logical_bytes": logical,
        "categories": counts, "planned_files": len(plan), "planned_bytes": planned_bytes,
        "estimated_savings_bytes": planned_savings, "all_eligible_estimated_bytes": eligible_savings,
        "estimate_notice": "Heuristic savings estimate only. Actual savings may be zero.",
        "directstorage_warning": direct, "warnings": [WARNING] if direct else [],
        "preview": (selected + other)[:preview_limit], "scan_errors": errors, "cancelled": cancelled,
        "fingerprint": fingerprint.hexdigest(),
    }
    return root, plan, report


def analyze_folder(path, *, algorithm="xpress16k", min_size_bytes=DEFAULT_MIN_SIZE,
                   max_files=None, progress=None, cancel=None, preview_limit=100):
    return _plan(path, algorithm, min_size_bytes, max_files, progress, cancel, preview_limit)[2]


def _process(db, sid, root, item, algorithm, minimum, verify, runner):
    p, fid = item.path, item.file_id
    before = after = sha = post = None
    attempted = False

    def commit_intent():
        nonlocal attempted
        Journal.begin_file(db, sid, p, fid, item.size, before, sha)
        attempted = True

    try:
        windows.check_file(root, p, fid, minimum=minimum)
        before = windows.disk_size(p)
        sha = digest(p) if verify else None
        windows.compress_one(root, p, fid, algorithm, runner, minimum,
                             (item.size, item.mtime), commit_intent)
        windows.check_file(root, p, fid, owned=True)
        post = None
        if verify:
            try:
                post = digest(p)
            except (OSError, ValueError) as exc:
                msg = f"Post-compression SHA-256 verification failed: {exc or type(exc).__name__}"
                Journal.result(db, sid, p, "VERIFICATION_FAILED", after, None, msg)
                return "VERIFICATION_FAILED", 0, msg
        if verify and sha != post:
            with suppress(OSError):
                after = windows.disk_size(p)
            msg = "SHA-256 mismatch. Compression stopped. "
            try:
                windows.restore_one(root, p, fid, runner)
                msg += "Decompression succeeded. "
                if digest(p) != sha:
                    status = "ROLLBACK_FAILED"
                    msg += "Bytes still differ. Recover from backup or verify in the launcher."
                else:
                    status = "INTEGRITY_ROLLED_BACK"
                    msg += "Original hash matches again."
            except (OSError, ValueError) as exc:
                status = "ROLLBACK_FAILED"
                msg += f"Automatic rollback failed: {exc or type(exc).__name__}"
            Journal.result(db, sid, p, status, after, post, msg)
            return status, 0, msg
        after = windows.disk_size(p)
        if runner is None and not windows.wof_state(p):
            Journal.result(db, sid, p, "UNCHANGED", after, post)
            return "UNCHANGED", 0, None
    except (OSError, ValueError) as exc:
        err_msg = str(exc) or type(exc).__name__
        # If compact may have run, leave a recoverable intent on ambiguous failures.
        status = "FAILED"
        if attempted:
            status = "UNCERTAIN"
            if runner is None:
                try:
                    windows.check_file(root, p, fid, owned=True)
                    if not windows.wof_state(p):
                        status = "FAILED"
                except (OSError, ValueError):
                    pass
            Journal.result(db, sid, p, status, after, post, err_msg)
        else:
            Journal.begin_file(db, sid, p, fid, item.size, before, sha, failure=err_msg)
        return status, 0, err_msg
    Journal.result(db, sid, p, "COMPRESSED", after, post)
    return "COMPRESSED", before - after, None


def compress_folder(path, algorithm="xpress16k", *, dry_run=True,
                    min_size_bytes=DEFAULT_MIN_SIZE, verify_sha256=False,
                    max_files=None, progress=None, cancel=None, runner=None,
                    journal_path=None, expected_fingerprint=None, preview_limit=100):
    """Progress receives dictionaries. Cancel accepts an Event or zero-argument callable."""
    if type(dry_run) is not bool or type(verify_sha256) is not bool:
        raise ValueError("dry_run and verify_sha256 must be booleans")
    root, plan, report = _plan(path, algorithm, min_size_bytes, max_files,
                               progress, cancel, preview_limit)
    report.update(dry_run=dry_run, session_id=None, compressed=0, unchanged=0,
                  failed=0, saved_bytes=0, errors=[], verify_sha256=verify_sha256)
    if dry_run or report["cancelled"]:
        return report
    if expected_fingerprint is not None and report["fingerprint"] != expected_fingerprint:
        raise ValueError("Folder changed. Analyze again before applying.")
    if report["scan_errors"]:
        raise ValueError("Incomplete scan. Resolve the listed scan errors before applying.")
    if not plan:
        return report
    if runner is None:
        windows.require_ntfs(root)
    journal = Journal(journal_path)
    with journal.writer(root) as db:
        sid = report["session_id"] = journal.start(db, root, algorithm)
        end_state = "INTERRUPTED"
        try:
            for index, item in enumerate(plan, 1):
                if _cancelled(cancel):
                    report["cancelled"] = True
                    break
                status, saved, error = _process(db, sid, root, item, algorithm, min_size_bytes,
                                                verify_sha256, runner)
                if status == "COMPRESSED":
                    report["compressed"] += 1
                    report["saved_bytes"] += saved
                elif status == "UNCHANGED":
                    report["unchanged"] += 1
                else:
                    report["failed"] += 1
                    report["errors"].append({"file_path": str(item.path), "status": status, "error": error or status})
                if status in {"INTEGRITY_ROLLED_BACK", "ROLLBACK_FAILED", "VERIFICATION_FAILED"}:
                    end_state = "INTEGRITY_ALERT"
                    raise IntegrityError(report)
                _emit(progress, phase="compression", completed=index, total=len(plan),
                      file_path=str(item.path), status=status, session_id=sid)
            end_state = ("CANCELLED" if report["cancelled"] else
                         "PARTIAL" if report["failed"] else "COMPLETED")
        finally:
            journal.finish(db, sid, end_state)
    return report
