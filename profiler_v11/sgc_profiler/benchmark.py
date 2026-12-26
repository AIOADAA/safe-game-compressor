"""Bounded local traversal and the sgc-profiler command line."""

from __future__ import annotations

import argparse
import re
import stat
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

from . import __version__, reporters
from ._output import destination
from ._paths import Refused, directory, literal
from .estimator import (
    CATEGORIES, CAVEAT, DEFAULT_BYTES, HEADER, HIGH_GAIN, MAX_BYTES, MEDIUM_GAIN,
    SKIP_INCOMPRESSIBLE, ReadBudget, _sample, positive,
)

MIB = 1 << 20
MAX_EXTENSIONS = 256
DEFAULT_FILES = 4096
DEFAULT_MIB = 64
DEFAULT_ENTRIES = 50_000
DEFAULT_DEPTH = 32


def _bytes(mib):
    # Parse fixed-point decimal input without rounding up or permitting exponents.
    match = re.fullmatch(r"([0-9]{1,5})(?:\.([0-9]{1,6}))?", str(mib))
    if not match:
        raise ValueError("invalid sample limit")
    whole, fraction = match.groups()
    micros = int(whole) * 1_000_000 + int((fraction or "").ljust(6, "0"))
    return positive(micros * MIB // 1_000_000, 65536 * MIB)


@dataclass(frozen=True, slots=True)
class Limits:
    max_files: int
    max_sample_bytes: int
    max_bytes_per_file: int
    max_entries: int
    max_depth: int

    def __post_init__(self):
        positive(self.max_files, 100_000)
        positive(self.max_sample_bytes, 65536 * MIB)
        positive(self.max_bytes_per_file, MAX_BYTES)
        positive(self.max_entries, 100_000)
        positive(self.max_depth, 64)


def _categories():
    return dict.fromkeys(CATEGORIES, 0)


def _row():
    return {"files": 0, "size_bytes": 0, "sampled_bytes": 0,
            "categories": _categories(), "estimated_savings_bytes": [0, 0]}


def _add(row, result):
    row["files"] += 1
    row["size_bytes"] += result.size_bytes
    row["sampled_bytes"] += result.sampled_bytes
    row["categories"][result.category] += 1
    for index, amount in enumerate(result.estimated_savings_bytes):
        row["estimated_savings_bytes"][index] += amount


def _extension(name):
    suffix = Path(name).suffix
    if not suffix:
        return "(none)"
    if re.fullmatch(r"\.[A-Za-z0-9]{1,12}", suffix):
        return suffix.lower()
    return "(other)"


class _Scan:
    def __init__(self, limits: Limits):
        self.limits = limits
        self.budget = ReadBudget(limits.max_sample_bytes)
        self.summary = _row()
        self.rejected = Counter()
        self.errors = 0
        self.dirs = 0
        self.entries = 0
        self.candidates = 0
        self.extensions = {}
        self.hotspots = {}
        self.limited = set()
        self.stop = False

    def record(self, name, result):
        ext = _extension(name)
        if ext not in self.extensions and len(self.extensions) >= MAX_EXTENSIONS - (0 if "(other)" in self.extensions else 1):
            ext = "(other)"
        _add(self.summary, result)
        if ext not in self.extensions:
            self.extensions[ext] = _row()
        _add(self.extensions[ext], result)
        if result.size_bytes < MIB:
            return
        if result.category in (HIGH_GAIN, MEDIUM_GAIN):
            kind = "compressible"
        elif (result.category == SKIP_INCOMPRESSIBLE and result.sampled_bytes >= 4096
              and result.entropy >= 7.8):
            kind = "possibly_precompressed"
        else:
            return
        row = self.hotspots.setdefault((kind, ext), {"kind": kind, "extension": ext,
                                                      "files": 0, "size_bytes": 0})
        row["files"] += 1
        row["size_bytes"] += result.size_bytes

    def _names(self, parent):
        # One additional name distinguishes an exact fit from overflow. Do not
        # process an arbitrary, filesystem-ordered prefix of an oversized directory.
        names = []
        with parent.names() as children:
            for child in children:
                if self.entries == self.limits.max_entries:
                    self.stop = True
                    self.limited.add("max_entries")
                    return []
                self.entries += 1
                names.append(child.name)
        names.sort()
        return names

    def walk(self, parent, depth=0):
        try:
            names = self._names(parent)
        except OSError:
            if depth == 0:
                raise
            self.errors += 1
            return
        if self.stop:
            return
        self.dirs += 1
        for name in names:
            if self.stop:
                return
            if self.candidates >= self.limits.max_files:
                self.limited.add("max_files")
                self.stop = True
                return
            if self.budget.remaining == 0:
                self.limited.add("max_sample_bytes")
                self.stop = True
                return
            try:
                st = parent.child_stat(name)
            except Refused as exc:
                self.candidates += 1
                self.rejected[exc.reason] += 1
                continue
            except OSError:
                self.candidates += 1
                self.errors += 1
                continue
            if stat.S_ISDIR(st.st_mode):
                if depth >= self.limits.max_depth:
                    self.limited.add("max_depth")
                    continue
                try:
                    with parent.child_dir(name, st) as child:
                        self.walk(child, depth + 1)
                except Refused as exc:
                    self.rejected[exc.reason] += 1
                except OSError:
                    self.errors += 1
                continue
            if self.budget.remaining < min(HEADER, st.st_size, self.limits.max_bytes_per_file):
                self.limited.add("max_sample_bytes")
                self.stop = True
                return
            self.candidates += 1
            try:
                result = _sample(parent, name, st, self.limits.max_bytes_per_file, self.budget)
            except Refused as exc:
                self.rejected[exc.reason] += 1
            except OSError:
                self.errors += 1
            else:
                if result.sampled_bytes < min(st.st_size, self.limits.max_bytes_per_file):
                    self.limited.add("max_sample_bytes")
                self.record(name, result)

    def finish(self):
        return {
            "schema": "sgc-profile/v1",
            "tool": {"name": "sgc_profiler", "version": __version__},
            "caveat": CAVEAT,
            "limits": asdict(self.limits),
            "coverage": {
                "entries_collected": self.entries, "directories_scanned": self.dirs,
                "candidates_considered": self.candidates,
                "bytes_read": self.limits.max_sample_bytes - self.budget.remaining,
                "refusals": dict(sorted(self.rejected.items())), "io_errors": self.errors,
                "limited_by": sorted(self.limited),
            },
            "summary": self.summary,
            "extensions": dict(sorted(self.extensions.items())),
            "hotspots": [self.hotspots[k] for k in sorted(self.hotspots)],
        }


def _run(root, limits, output=None, fmt=None):
    path = literal(root)
    if not path.name:
        raise Refused("root")
    with directory(path) as parent, destination(output, parent) as target:
        scan = _Scan(limits)
        scan.walk(parent)
        report = scan.finish()
        if fmt is not None:
            data = reporters.render(report, fmt)
            if target is None:
                sys.stdout.write(data)
            else:
                target.publish(data.encode("utf-8"))
        return report


def profile_directory(root, *, max_files=DEFAULT_FILES, max_samples_mb=DEFAULT_MIB,
                      max_bytes_per_file=DEFAULT_BYTES, max_entries=DEFAULT_ENTRIES,
                      max_depth=DEFAULT_DEPTH):
    """Return a JSON-compatible aggregate. Does not write a report."""
    limits = Limits(max_files, _bytes(max_samples_mb), max_bytes_per_file, max_entries, max_depth)
    return _run(root, limits)


profile = profile_directory


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes rejected user input.
        self.print_usage(sys.stderr)
        self.exit(2, "sgc_profiler: invalid arguments. See profile --help.\n")


def _integer(raw):
    if not re.fullmatch(r"[0-9]{1,9}", raw):
        raise ValueError("integer required")
    return int(raw)


def main(argv=None):
    parser = _Parser(prog="sgc_profiler", description=CAVEAT, allow_abbrev=False)
    subs = parser.add_subparsers(dest="command", required=True)
    cmd = subs.add_parser("profile", help="Read-only local directory scan",
                          description=CAVEAT, allow_abbrev=False,
                          formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    cmd.add_argument("directory", help="local game directory")
    cmd.add_argument("--format", choices=reporters.FORMATS, default="text", help="report format")
    cmd.add_argument("--max-files", type=_integer, default=DEFAULT_FILES, help="candidate limit")
    cmd.add_argument("--max-samples-mb", default=str(DEFAULT_MIB), help="total MiB, up to 6 decimals")
    cmd.add_argument("--max-bytes-per-file", type=_integer, default=DEFAULT_BYTES, help="per-file cap")
    cmd.add_argument("--max-entries", type=_integer, default=DEFAULT_ENTRIES, help="entry budget")
    cmd.add_argument("--max-depth", type=_integer, default=DEFAULT_DEPTH, help="subdirectory levels")
    cmd.add_argument("--output", help="new file outside the scanned tree, otherwise stdout")
    args = parser.parse_args(argv)
    try:
        limits = Limits(args.max_files, _bytes(args.max_samples_mb), args.max_bytes_per_file,
                        args.max_entries, args.max_depth)
        report = _run(args.directory, limits, args.output, args.format)
        if report["coverage"]["io_errors"]:
            print("sgc_profiler: incomplete scan due to I/O errors.", file=sys.stderr)
            return 1
        return 0
    except FileExistsError:
        print("sgc_profiler: output already exists. Choose a new name.", file=sys.stderr)
        return 1
    except (Refused, ValueError, TypeError):
        print("sgc_profiler: refused path or invalid limits.", file=sys.stderr)
        return 2
    except (OSError, OverflowError):
        print("sgc_profiler: unable to read input or publish report.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
