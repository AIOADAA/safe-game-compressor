"""Deterministic sample estimates. No WOF calls or writes."""

from __future__ import annotations

import math
import os
import zlib
from collections import Counter
from dataclasses import dataclass

from ._paths import Refused, directory, literal, open_asset

CAVEAT = "estimate only, NOT measured NTFS WOF savings"
HIGH_GAIN = "HIGH_GAIN"
MEDIUM_GAIN = "MEDIUM_GAIN"
LOW_GAIN = "LOW_GAIN"
SKIP_INCOMPRESSIBLE = "SKIP_INCOMPRESSIBLE"
CATEGORIES = (HIGH_GAIN, MEDIUM_GAIN, LOW_GAIN, SKIP_INCOMPRESSIBLE)
DEFAULT_BYTES = 192 * 1024
MAX_BYTES = 16 * 1024 * 1024
BLOCK = 64 * 1024
HEADER = 12
_THIN = {bytes.fromhex(s) for s in ("feedface", "cefaedfe", "feedfacf", "cffaedfe")}
_FAT = {bytes.fromhex(s) for s in ("cafebabe", "bebafeca", "cafebabf", "bfbafeca")}
_CP_TAGS = frozenset({1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 16, 17, 18, 19, 20})


def positive(value: int, maximum: int) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError("integer limit outside supported range")
    return value


def _entropy(counts, size):
    if not size:
        return 0.0
    return max(0.0, min(8.0, math.fsum((n / size) * math.log2(size / n)
                                       for n in counts.values() if n)))


def shannon_entropy(data: bytes) -> float:
    """Bits per byte, with empty input defined as zero."""
    return _entropy(Counter(data), len(data))


def detect_magic(head: bytes) -> str | None:
    """Identify native/script headers. CAFEBABE can also start Java bytecode."""
    if head.startswith(b"MZ"):
        return "mz"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"#!"):
        return "shebang"
    sig = bytes(head[:4])
    if sig in _THIN:
        return "mach_o"
    if sig not in _FAT:
        return None
    if sig == b"\xca\xfe\xba\xbe" and len(head) >= 8:
        minor = int.from_bytes(head[4:6], "big")
        major = int.from_bytes(head[6:8], "big")
        version = (45 <= major <= 100 and
                   (major <= 55 or minor in (0, 65535)))
        # When available, require a usable constant pool prefix. A fat header
        # with 52 slices and a standard CPU type would fail this second test.
        # Also reject known Mach-O fat CPU types at bytes 8..12 (Wave 4 hardening).
        cpu_type = int.from_bytes(head[8:12], "big") if len(head) >= 12 else None
        macho_cpus = {0x00000007, 0x0000000C, 0x00000012, 0x01000007, 0x0100000C, 0x01000107}
        pool = int.from_bytes(head[8:10], "big")
        valid = len(head) < 10 or (
            pool > 1
            and (len(head) < 11 or head[10] in _CP_TAGS)
            and cpu_type not in macho_cpus
        )
        if version and valid:
            return "java_class"
    return "mach_o_fat"


def is_executable_magic(head: bytes) -> bool:
    return detect_magic(head) not in (None, "java_class")


def sample_plan(size: int, max_bytes_per_file: int = DEFAULT_BYTES) -> tuple[tuple[int, int], ...]:
    """Nonoverlapping (offset, length) pairs. The first window includes the header."""
    if type(size) is not int or size < 0:
        raise ValueError("invalid size")
    cap = positive(max_bytes_per_file, MAX_BYTES)
    if not size:
        return ()
    if size <= cap:
        return ((0, size),)
    if cap < min(HEADER, size):
        raise Refused("header_budget")
    head = max(HEADER, (cap + 2) // 3)
    middle = (cap - head) // 2
    tail = cap - head - middle
    center = max(head, min((size - middle) // 2, size - tail - middle))
    return tuple((offset, length) for offset, length in
                 ((0, head), (center, middle), (size - tail, tail)) if length)


@dataclass(slots=True)
class ReadBudget:
    """One ledger for all reads, including subsequently refused files."""
    remaining: int

    def read(self, fd: int, length: int) -> bytes:
        if not 0 < length <= min(BLOCK, self.remaining):
            raise Refused("read_limit")
        data = os.read(fd, length)
        self.remaining -= len(data)
        if len(data) != length:
            raise Refused("short_read")
        return data


@dataclass(frozen=True, slots=True)
class Estimate:
    category: str
    size_bytes: int
    sampled_bytes: int
    entropy: float
    zlib1_bytes: int
    zlib6_bytes: int
    estimated_savings_bytes: tuple[int, int]
    caveat: str = CAVEAT

    @property
    def zlib_ratios(self) -> tuple[float, float]:
        """Compressed/input ratios. Empty data has a neutral ratio."""
        if not self.sampled_bytes:
            return 1.0, 1.0
        return self.zlib1_bytes / self.sampled_bytes, self.zlib6_bytes / self.sampled_bytes


def _estimate(size, n, counts, compressed):
    entropy = round(_entropy(counts, n), 6)
    gains = [max(0, (n - total) * 10_000 // n) if n else 0 for total in compressed]
    # All arithmetic after the entropy calculation uses integer basis points.
    penalty = max(0, round((entropy - 7.0) * 800))
    score = max(0, sum(gains) // 2 - penalty)
    if n < 64 or score < 400:
        category, bounds = SKIP_INCOMPRESSIBLE, (0, 0)
    else:
        category = HIGH_GAIN if score >= 5000 else MEDIUM_GAIN if score >= 2000 else LOW_GAIN
        low = max(0, min(gains) - penalty) * 50 // 100
        high = max(0, max(gains) - penalty) * 90 // 100
        bounds = (size * low // 10_000, size * high // 10_000)
    return Estimate(category, size, n, entropy, *compressed, bounds)


def _sample(parent, name, st, cap: int, budget: ReadBudget) -> Estimate:
    size = st.st_size
    counts = Counter()
    totals = [0, 0]
    n = 0
    with open_asset(parent, name, st) as fd:
        for offset, length in sample_plan(size, min(cap, budget.remaining)):
            os.lseek(fd, offset, os.SEEK_SET)
            streams = (zlib.compressobj(1), zlib.compressobj(6))
            while length:
                first = n == 0
                chunk = budget.read(fd, min(HEADER if first else BLOCK, length))
                if first and is_executable_magic(chunk):
                    raise Refused("executable_magic")
                counts.update(chunk)
                n += len(chunk)
                length -= len(chunk)
                for i, stream in enumerate(streams):
                    totals[i] += len(stream.compress(chunk))
            for i, stream in enumerate(streams):
                totals[i] += len(stream.flush())
    return _estimate(size, n, counts, totals)


def estimate_file(path, max_bytes_per_file: int = DEFAULT_BYTES) -> Estimate:
    """Estimate one file, or raise Refused, ValueError or OSError. Never returns data."""
    cap = positive(max_bytes_per_file, MAX_BYTES)
    path = literal(path)
    with directory(path.parent) as parent:
        return _sample(parent, path.name, parent.child_stat(path.name), cap, ReadBudget(cap))
