"""Validate literal paths before normalization. Walk one child per pinned parent."""

from __future__ import annotations

import os
import re
import stat
import unicodedata
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

if os.name == "nt":
    from . import _windows


class Refused(ValueError):
    """Policy decision. Only fixed reason codes may cross the reporting boundary."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


_DEVICES = re.compile(r"(?:con|prn|aux|nul|clock\$|conin\$|conout\$|com[0-9]|lpt[0-9])")
_MARKERS = (
    "easyanticheat", "battleye", "battleeye", "vanguard", "nprotect", "gameguard",
    "nexongamesecurity", "xigncode", "punkbuster", "faceit", "equ8", "ricochet",
    "mhyprot", "acebase", "anticheat", "beservice", "bedaisy", "vgkdriver",
    "wellbia", "anticheatexpert",
)
_TOKEN = re.compile(r"(?:^|[^a-z0-9])(?:eac|vgk|vgc|bac)(?:$|[^a-z0-9]|[0-9])"
                    r"|(?:^|[^a-z0-9])ngs|ngs[0-9]|nexonngs")
_SYSTEM = {"windows", "windowsapps", "$recycle.bin", "system volume information",
           "system32", "syswow64", "pagefile.sys", "hiberfil.sys", "swapfile.sys",
           "desktop.ini", "thumbs.db", "bootmgr"}
# Data containers such as .bin may hold assets. Inspect their magic.
_PROGRAMS = frozenset("""
.exe .dll .sys .drv .ocx .asi .pyd .msi .scr .cpl .efi .cat .mui .com .bat
.cmd .ps1 .vbs .vbe .js .jse .wsf .hta .lnk .url .msix .msp .msu .acm .ax
.so .dylib .node .jar .py .pyc .sh .wasm .xll .vxd .sfx
""".split())


def _key(name: str) -> str:
    return unicodedata.normalize("NFKC", name).casefold()


def component(name: str) -> None:
    key = _key(name)
    if (not key or key in (".", "..") or key.endswith((" ", "."))
            or any(ch in '/\\:*?"<>|' or unicodedata.category(ch) in {"Cc", "Cf", "Cs"}
                   for ch in key)
            or _DEVICES.fullmatch(key.partition(".")[0].strip())):
        raise Refused("unsafe_name")
    if key.startswith(".") or key in _SYSTEM:
        raise Refused("hidden_system")
    flat = re.sub("[^a-z0-9]", "", key)
    if (any(marker in flat for marker in _MARKERS) or _TOKEN.search(key)
            or flat.startswith(("eaclauncher", "eacsetup", "eacservice", "eacclient"))):
        raise Refused("anti_cheat")


def literal(value) -> Path:
    raw = os.fspath(value)
    if (not isinstance(raw, str) or len(raw) > 32767 or not raw.strip()
            or raw.replace("\\", "/").startswith("//")):
        raise Refused("unsafe_path")
    win = PureWindowsPath(raw)
    if win.drive and (os.name != "nt" or not win.is_absolute()
                      or not re.fullmatch(r"[a-zA-Z]:", win.drive)):
        raise Refused("unsafe_path")
    if (os.name == "nt" and win.root and not win.drive) or (os.name != "nt" and "\\" in raw):
        raise Refused("unsafe_path")
    # Pure paths retain '..' but discard redundant '.' components.
    for name in win.parts[1 if win.anchor else 0:]:
        component(name)
    path = Path(raw).absolute()
    # Bound the number of pinned ancestors independently of recursion below root.
    if len(path.parts) > 129 or len(str(path)) > 32767:
        raise Refused("unsafe_path")
    if os.name == "nt" and (not re.fullmatch(r"[a-zA-Z]:", path.drive)
                            or not _windows.local_drive(path.anchor)):
        raise Refused("nonlocal")
    for name in path.parts[1:]:
        component(name)
    return path


def attributes(flags: int, *, anchor: bool = False) -> None:
    if flags & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise Refused("link_reparse")
    if not anchor and flags & (stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM):
        raise Refused("hidden_system")
    if flags & (stat.FILE_ATTRIBUTE_OFFLINE | 0x40000 | 0x400000):  # recall on open/data
        raise Refused("offline")


def inspect(st, *, anchor=False) -> None:
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0):
        raise Refused("link_reparse")
    attributes(getattr(st, "st_file_attributes", 0), anchor=anchor)
    if getattr(st, "st_flags", 0) & getattr(stat, "UF_HIDDEN", 0):
        raise Refused("hidden_system")
    if stat.S_ISDIR(st.st_mode):
        return
    if not stat.S_ISREG(st.st_mode):
        raise Refused("special")
    if st.st_nlink != 1:
        raise Refused("hardlink")


def identity(st):
    if not st.st_ino:
        raise Refused("identity")
    return st.st_dev, st.st_ino


@dataclass(frozen=True, slots=True)
class Directory:
    path: Path
    fd: int | None  # Windows holds the native directory handle in the surrounding context.
    chain: tuple[tuple[int, int], ...]

    def names(self):
        return os.scandir(self.path if self.fd is None else self.fd)

    def child_stat(self, name: str):
        component(name)
        if self.fd is None:
            path = self.path / name
            attributes(_windows.attributes(path))
            st = path.lstat()
        else:
            st = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        inspect(st)
        if st.st_dev != self.chain[-1][0]:
            raise Refused("mount")
        return st

    @contextmanager
    def child_dir(self, name, st):
        component(name)
        with _pin(self.path / name, self, st) as child:
            yield child


@contextmanager
def _pin(path: Path, parent: Directory | None, expected=None):
    chain = parent.chain if parent else ()
    anchor = not path.name
    if os.name == "nt":
        attributes(_windows.attributes(path), anchor=anchor)
        handle = _windows.pin(path, True, attributes, Refused)
        cleanup = _windows.close
        fd = None
    else:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        handle = fd = (os.open(path, flags) if not parent else
                       os.open(path.name, flags, dir_fd=parent.fd))
        cleanup = os.close
    try:
        st = path.lstat() if fd is None else os.fstat(fd)
        inspect(st, anchor=anchor)
        if not stat.S_ISDIR(st.st_mode):
            raise Refused("type")
        key = identity(st)
        if expected is not None and key != identity(expected):
            raise Refused("changed")
        if key in chain:
            raise Refused("cycle")
        yield Directory(path, fd, chain + (key,))
    finally:
        cleanup(handle)


@contextmanager
def directory(path: Path):
    """Keep ancestors pinned. Reject links even above a user-selected root."""
    path = literal(path)
    with ExitStack() as stack:
        current = None
        for part in (*reversed(path.parents), path):
            if current is None:
                st = part.lstat()
            elif current.fd is None:
                attributes(_windows.attributes(part))
                st = part.lstat()
            else:
                st = os.stat(part.name, dir_fd=current.fd, follow_symlinks=False)
            inspect(st, anchor=not part.name)
            if not stat.S_ISDIR(st.st_mode):
                raise Refused("type")
            current = stack.enter_context(_pin(part, current, st))
        yield current


def _snapshot(st):
    inspect(st)
    if not stat.S_ISREG(st.st_mode):
        raise Refused("type")
    if os.name != "nt":
        return identity(st), st.st_size, st.st_mtime_ns, getattr(st, "st_ctime_ns", None)
    return identity(st), st.st_size, st.st_mtime_ns


@contextmanager
def open_asset(parent: Directory, name: str, st):
    component(name)
    if _key(Path(name).suffix) in _PROGRAMS:
        raise Refused("executable_extension")
    expected = _snapshot(st)
    if parent.fd is None:
        fd = _windows.pin(parent.path / name, False, attributes, Refused)
    else:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent.fd)
    try:
        if _snapshot(os.fstat(fd)) != expected:
            raise Refused("changed")
        yield fd
        if _snapshot(os.fstat(fd)) != expected or _snapshot(parent.child_stat(name)) != expected:
            raise Refused("changed")
    finally:
        os.close(fd)
