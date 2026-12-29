"""Shared deny rules. Never resolve a caller-supplied path before inspecting it."""
from __future__ import annotations

import os
import re
import stat
import unicodedata
from enum import StrEnum
from pathlib import Path, PureWindowsPath

DEFAULT_MIN_SIZE = 65536


class Category(StrEnum):
    COMPRESS = "COMPRESS"
    SKIP_ANTICHEAT = "SKIP_ANTICHEAT"
    SKIP_EXECUTABLE = "SKIP_EXECUTABLE"
    SKIP_PRECOMPRESSED = "SKIP_PRECOMPRESSED"
    SKIP_TOO_SMALL = "SKIP_TOO_SMALL"
    SKIP_SYSTEM_OR_HIDDEN = "SKIP_SYSTEM_OR_HIDDEN"
    SKIP_LINK = "SKIP_LINK"


BINARY = frozenset([".exe", ".dll", ".sys", ".drv", ".ocx", ".asi", ".pyd", ".msi", ".scr", ".cpl", ".efi", ".cat", ".mui", ".bin", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".url", ".msix", ".msp", ".msu", ".acm", ".ax", ".so", ".dylib", ".node", ".jar", ".class", ".py", ".pyc", ".sh", ".wasm", ".xll", ".vxd", ".sfx"])
PACKED = frozenset([".mp4", ".mkv", ".avi", ".mov", ".webm", ".bik", ".bk2", ".ogg", ".mp3", ".flac", ".aac", ".m4a", ".zip", ".7z", ".rar", ".gz", ".xz", ".zst", ".lz4", ".wem", ".bnk", ".usm", ".upx", ".jpg", ".jpeg", ".png", ".webp", ".bz2", ".heic", ".opus"])
ANTICHEAT = (
    "easyanticheat", "battleye", "vanguard", "riot vanguard", "nprotect",
    "gameguard", "ngs", "nexon game security", "xigncode", "punkbuster",
    "faceit", "equ8", "ricochet", "eaanticheat", "mhyprot", "ace-base", "anticheat",
)
SYSTEM = {"windows", "windowsapps", "$recycle.bin", "system volume information"}
HIDDEN = stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM
REPARSE = stat.FILE_ATTRIBUTE_REPARSE_POINT
WOF_TAG = 0x80000017
_UNSAFE = re.compile(r'[\x00-\x1f*?<>|"\/:]')
_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(?:\s*\.|$)", re.IGNORECASE)


def _key(s):
    return unicodedata.normalize("NFKC", s).casefold()


def _flat(s):
    return re.sub(r"[^a-z0-9]", "", _key(s))


_MARKERS = tuple(_flat(k) for k in ANTICHEAT if k != "ngs")


def is_anticheat(path) -> bool:
    """Intentionally protect normalized substrings, even in names like ricochet_sound.raw."""
    for part in PureWindowsPath(path).parts:
        name = _flat(part)
        # "settings" and "strings" end in ngs. Match NGS as a token or prefix.
        if any(k in name for k in _MARKERS) or re.search(r"(?:^|[^a-z0-9])ngs|nexonngs", _key(part)):
            return True
    return False


def is_system_path(path) -> bool:
    return any(_key(s).rstrip(" .") in SYSTEM for s in PureWindowsPath(path).parts)


def literal_path(path) -> Path:
    """Reject ambiguous Win32 spellings, streams, traversal, wildcards and shares."""
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or raw.replace("/", "\\").startswith("\\\\"):
        raise ValueError("Provide a nonempty local folder or file path")
    w = PureWindowsPath(raw)
    if w.drive and (not w.is_absolute() or os.name != "nt"):
        raise ValueError("Unsupported drive path")
    if os.name == "nt" and w.root and not w.drive:
        raise ValueError("Include the drive letter")
    if os.name != "nt" and "\\" in raw:
        raise ValueError("Ambiguous path")
    for part in w.parts[1 if w.anchor else 0:]:
        if (part == ".." or part.endswith((" ", ".")) or _UNSAFE.search(part)
                or _RESERVED.match(part)):
            raise ValueError("Unsafe or ambiguous path component")
    return Path(raw).absolute()


def attrs(st):
    return getattr(st, "st_file_attributes", 0)


def is_link(st) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(attrs(st) & REPARSE)


def _long_form(p: Path) -> None:
    """Reject short aliases that could hide a protected name on Windows."""
    if os.name == "nt":
        import ctypes as c
        buf = c.create_unicode_buffer(32768)
        fun = c.WinDLL("kernel32", use_last_error=True).GetLongPathNameW
        fun.argtypes = [c.c_wchar_p, c.c_wchar_p, c.c_uint32]
        fun.restype = c.c_uint32
        n = fun(str(p), buf, len(buf))
        if not 0 < n < len(buf) or buf.value.casefold() != str(p).casefold():
            raise ValueError("Use a full, unaliased Windows path")


def directory_chain(p: Path, *, private=False):
    for d in (*reversed(p.parents), p):
        st = d.lstat()
        if is_link(st) or not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"Linked or non-directory ancestor: {d}")
        if not private and d.name and (d.name.startswith(".") or attrs(st) & HIDDEN):
            raise ValueError(f"Hidden or system directory: {d}")
    _long_form(p)


def validate_root(path) -> Path:
    p = literal_path(path)
    if p.parent == p or is_system_path(p):
        raise ValueError("Select an individual game folder outside protected locations")
    directory_chain(p)
    if os.name == "nt" and p.resolve(strict=True) != p:
        raise ValueError("Choose a direct local path without mount aliases")
    return p


def checked_size(value, name="min_size_bytes"):
    if type(value) is not int or value < 0:
        raise ValueError(f"{name} must be a nonnegative integer")
    return value


def classify_file(path, min_size_bytes=DEFAULT_MIN_SIZE, *, root=None,
                  _walk_stat=None, _owned_wof=False) -> Category:
    """Public classifier. _walk_stat is used only for previously checked walk parents."""
    checked_size(min_size_bytes)
    C = Category
    try:
        p = literal_path(path)
        if root is not None and not p.is_relative_to(literal_path(root)):
            return C.SKIP_SYSTEM_OR_HIDDEN
        if is_system_path(p):
            return C.SKIP_SYSTEM_OR_HIDDEN
        if _walk_stat is None:
            for d in reversed(p.parents):
                s = d.lstat()
                if is_link(s):
                    return C.SKIP_LINK
                if d.name.startswith(".") or (d.name and attrs(s) & HIDDEN):
                    return C.SKIP_SYSTEM_OR_HIDDEN
        st = _walk_stat if _walk_stat is not None else p.lstat()
        if is_link(st) and not (_owned_wof and not stat.S_ISLNK(st.st_mode)
                                and getattr(st, "st_reparse_tag", 0) == WOF_TAG):
            return C.SKIP_LINK
        if st.st_nlink > 1 or not stat.S_ISREG(st.st_mode):
            return C.SKIP_LINK
        _long_form(p)
        if is_anticheat(p):
            return C.SKIP_ANTICHEAT
        if p.name.startswith(".") or attrs(st) & HIDDEN:
            return C.SKIP_SYSTEM_OR_HIDDEN
        if _key(p.suffix) in BINARY:
            return C.SKIP_EXECUTABLE
        if _key(p.suffix) in PACKED or attrs(st) & stat.FILE_ATTRIBUTE_COMPRESSED:
            return C.SKIP_PRECOMPRESSED
        if st.st_size < min_size_bytes:
            return C.SKIP_TOO_SMALL
        # Extra defense against renamed PE/ELF/Mach-O files.
        with p.open("rb") as f:
            sig = f.read(8)
        if sig.startswith((b"MZ", b"\x7fELF", b"#!")):
            return C.SKIP_EXECUTABLE
        if sig[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
            return C.SKIP_EXECUTABLE
        if sig[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca") and len(sig) == 8:
            # Distinguish Mach-O universal fat binary (32/64-bit, nfat_arch 1..20) from Java .class (version >= 45)
            byteorder = "big" if sig[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") else "little"
            nfat = int.from_bytes(sig[4:8], byteorder)
            if 1 <= nfat <= 20:
                return C.SKIP_EXECUTABLE
        return C.COMPRESS
    except (OSError, ValueError):
        return C.SKIP_SYSTEM_OR_HIDDEN
