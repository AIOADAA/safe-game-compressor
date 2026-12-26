"""Command line entry point."""
from __future__ import annotations

import argparse
import json
import signal
import sqlite3
import sys
import threading
from contextlib import contextmanager

from . import __version__
from .discovery import discover_games
from .engine import IntegrityError, analyze_folder, compress_folder
from .journal import Journal, restore_session
from .safety import DEFAULT_MIN_SIZE
from .windows import ALGORITHMS


def parser():
    app = argparse.ArgumentParser(prog="sgc", description="Preview game data compression on local NTFS.")
    app.add_argument("--version", action="version", version=__version__)
    commands = app.add_subparsers(dest="command", required=True)
    for name in ("scan", "analyze", "compress", "sessions", "restore", "webui"):
        sub = commands.add_parser(name, allow_abbrev=False)
        if name != "webui":
            sub.add_argument("--json", action="store_true", help="print machine-readable JSON")
        if name == "scan":
            for kind in ("steam", "nexon", "epic", "custom"):
                sub.add_argument("--" + kind, action="append", metavar="PATH")
        if name in ("analyze", "compress"):
            sub.add_argument("path")
            sub.add_argument("--algo", choices=ALGORITHMS, default="xpress16k")
            sub.add_argument("--min-size-bytes", type=int, default=DEFAULT_MIN_SIZE)
            sub.add_argument("--max-files", type=int)
        if name in ("compress", "restore"):
            sub.add_argument("--apply", action="store_true", help="change files (default is preview)")
        if name == "compress":
            sub.add_argument("--verify-sha256", action="store_true")
        if name == "sessions":
            sub.add_argument("--export", nargs="?", const="all", metavar="SESSION_ID",
                             help="emit full journal JSON for all sessions or one ID")
        if name == "restore":
            sub.add_argument("session_id")
        if name == "webui":
            sub.add_argument("--port", type=int, default=8765)
            sub.add_argument("--open", action="store_true", help="open the local dashboard")
    return app


def _print(result, machine):
    if machine:
        print(json.dumps(result, ensure_ascii=True, indent=2))
    elif isinstance(result, list):
        if not result:
            print("No entries.")
        for entry in result:
            print("  ".join(f"{k}={v}" for k, v in entry.items()))
    elif "categories" in result:
        print("DRY RUN" if result["dry_run"] else "APPLY", result["game_path"], result["algorithm"])
        for message in result["warnings"]:
            print("WARNING", message)
        for category, row in result["categories"].items():
            print(f"{category:24} {row['count']:8,}  {row['bytes']:16,} bytes")
        print(f"Plan {result['planned_files']:,} files, estimated savings "
              f"{result['estimated_savings_bytes']:,} bytes. {result['estimate_notice']}")
        for row in result["preview"][:12]:
            print(f"  {row['category']:24} {row['path']}")
        for issue in result["scan_errors"]:
            print("SCAN ERROR", issue)
        if not result["dry_run"]:
            print("Session", result["session_id"], "compressed", result["compressed"],
                  "unchanged", result["unchanged"], "failed", result["failed"],
                  "measured bytes saved", result["saved_bytes"])
            for issue in result["errors"]:
                print(issue["file_path"], issue["error"])
    else:
        print("DRY RUN" if result["dry_run"] else "RESTORE", result["session_id"],
              "planned", result["planned"], "restored", result["restored"], "failed", result["failed"])
        for p in result["files"]:
            print(" ", p)
        for error in result["errors"]:
            print(error["file_path"], error["error"])


@contextmanager
def _cancel_on_interrupt():
    flag = threading.Event()
    if threading.current_thread() is not threading.main_thread():
        yield flag
        return
    previous = signal.getsignal(signal.SIGINT)

    def stop(signum, frame):
        if flag.is_set():
            raise KeyboardInterrupt
        flag.set()
        print("Stopping safely after the current file.", file=sys.stderr)

    signal.signal(signal.SIGINT, stop)
    try:
        yield flag
    finally:
        signal.signal(signal.SIGINT, previous)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "scan":
            result = discover_games(steam_roots=args.steam, nexon_roots=args.nexon,
                                    epic_roots=args.epic, custom_paths=args.custom or ())
        elif args.command in ("analyze", "compress"):
            opts = {"algorithm": args.algo, "min_size_bytes": args.min_size_bytes, "max_files": args.max_files}
            if args.command == "compress":
                with _cancel_on_interrupt() as cancel:
                    result = compress_folder(args.path, dry_run=not args.apply, cancel=cancel,
                                             verify_sha256=args.verify_sha256, **opts)
            else:
                result = analyze_folder(args.path, **opts)
        elif args.command == "sessions":
            if args.export:
                data = Journal().export_json(None if args.export == "all" else args.export)
                print(json.dumps(json.loads(data), ensure_ascii=True, indent=2))
                return 0
            result = Journal().list_sessions()
        elif args.command == "restore":
            result = restore_session(args.session_id, dry_run=not args.apply)
        else:
            from .webui import serve
            serve(args.port, open_browser=args.open)
            return 0
        _print(result, args.json)
        if isinstance(result, dict) and result.get("cancelled"):
            return 130
        if isinstance(result, dict) and (result.get("failed") or result.get("scan_errors")):
            return 1
        return 0
    except IntegrityError as exc:
        _print(exc.report, args.json)
        return 3
    except (OSError, ValueError, sqlite3.Error) as exc:
        if getattr(args, "json", False):
            print(json.dumps({"error": str(exc)}))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted. Review sessions for incomplete operations.", file=sys.stderr)
        return 130
