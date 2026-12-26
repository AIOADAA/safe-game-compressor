"""Small Win32 boundary. All compact calls address exactly one absolute file."""
from __future__ import annotations

import ctypes as c
import os
import stat
import subprocess
from functools import cache
from pathlib import Path

from .safety import Category, attrs, classify_file, literal_path, validate_root

COMPACT = r"C:\Windows\system32\compact.exe"
ALGORITHMS = ("xpress16k", "lzx")
TIMEOUT = 300


@cache
def _dll(name):
    return c.WinDLL(name, use_last_error=True, winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32


def _function(dll, name, args, result=c.c_uint32):
    fn = getattr(_dll(dll), name)
    fn.argtypes = args
    fn.restype = result
    return fn


def disk_size(path) -> int:
    p = Path(path)
    if os.name != "nt":
        s = p.stat()
        return s.st_blocks * 512 if hasattr(s, "st_blocks") else s.st_size
    size = _function("kernel32.dll", "GetCompressedFileSizeW",
                     [c.c_wchar_p, c.POINTER(c.c_uint32)])
    high = c.c_uint32()
    c.set_last_error(0)
    low = size(str(p), c.byref(high))
    if low == 0xffffffff and c.get_last_error():
        raise c.WinError(c.get_last_error())
    return (high.value << 32) | low


def require_ntfs(path) -> None:
    if os.name != "nt":
        raise OSError("Apply and restore require local Windows NTFS")
    k = "kernel32.dll"
    path_buffer = c.create_unicode_buffer(32768)
    sysdir = _function(k, "GetSystemDirectoryW", [c.c_wchar_p, c.c_uint32])
    if not sysdir(path_buffer, len(path_buffer)) or Path(path_buffer.value) != Path(COMPACT).parent:
        raise OSError("Expected the Windows system directory at C:\\Windows\\System32")
    get_volume = _function(k, "GetVolumePathNameW", [c.c_wchar_p, c.c_wchar_p, c.c_uint32])
    if not get_volume(str(path), path_buffer, len(path_buffer)):
        raise c.WinError(c.get_last_error())
    drive = _function(k, "GetDriveTypeW", [c.c_wchar_p])
    if drive(path_buffer.value) not in {2, 3}:
        raise OSError("Only local disk volumes are supported")
    fs = c.create_unicode_buffer(64)
    info = _function(k, "GetVolumeInformationW", [
        c.c_wchar_p, c.c_wchar_p, c.c_uint32, c.c_void_p, c.c_void_p,
        c.c_void_p, c.c_wchar_p, c.c_uint32])
    if not info(path_buffer.value, None, 0, None, None, None, fs, len(fs)):
        raise c.WinError(c.get_last_error())
    if fs.value.upper() != "NTFS":
        raise OSError(f"NTFS required (found {fs.value})")


def wof_state(path) -> bool:
    """True for WOF file compression. Refuse unknown backing such as WIM."""
    flag = c.c_int32()
    provider = c.c_uint32()
    query = _function("wofutil.dll", "WofIsExternalFile", [
        c.c_wchar_p, c.POINTER(c.c_int32), c.POINTER(c.c_uint32),
        c.c_void_p, c.c_void_p], c.c_int32)
    hr = query(str(path), c.byref(flag), c.byref(provider), None, None)
    if hr < 0:
        raise OSError(f"WOF query failed, HRESULT 0x{hr & 0xffffffff:08X}")
    if flag.value and provider.value != 2:  # WOF_PROVIDER_FILE
        raise OSError("Unknown external file provider")
    return bool(flag.value)


def identity(st):
    return f"{st.st_dev}:{st.st_ino}"


def check_file(root, path, expected_id, *, owned=False, minimum=0):
    """Repeat policy at the operation boundary. A WOF file is not a name surrogate."""
    root = validate_root(root)
    p = literal_path(path)
    if not p.is_relative_to(root) or p == root:
        raise ValueError("File is outside its original game folder")
    status = classify_file(p, minimum, root=root, _owned_wof=owned)
    if status != Category.COMPRESS:
        raise ValueError(f"Safety recheck refused {p.name} ({status})")
    s = p.lstat()
    if identity(s) != expected_id or not s.st_ino:
        raise ValueError("File identity changed or is unavailable")
    return s


def _invoke(p, flags, runner):
    args = [COMPACT, *flags, "/q", str(p)]
    try:
        proc = (subprocess.run if runner is None else runner)(
            args, shell=False, timeout=TIMEOUT, capture_output=True, check=False,
            stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise OSError(f"compact.exe timed out after {exc.timeout}s") from exc
    if proc.returncode != 0:
        out = proc.stderr or proc.stdout or ""
        if isinstance(out, bytes):
            out = out.decode("oem" if os.name == "nt" else "utf-8", "replace")
        raise OSError(f"compact.exe exit {proc.returncode}: {out.strip()[:600]}")


def compress_one(root, p, file_id, algorithm, runner, minimum, snapshot, commit_intent):
    if algorithm not in ALGORITHMS:
        raise ValueError("Unsupported algorithm")
    s = check_file(root, p, file_id, minimum=minimum)
    if (s.st_size, s.st_mtime_ns) != snapshot:
        raise ValueError("File changed after analysis")
    if runner is None:
        require_ntfs(p)
        if wof_state(p):
            raise ValueError("File is already WOF compressed")
    # A rejected preflight must never create a recoverable intent for an
    # existing compressed file. Commit only after these checks have passed.
    commit_intent()
    s = check_file(root, p, file_id, minimum=minimum)
    if (s.st_size, s.st_mtime_ns) != snapshot:
        raise ValueError("File changed before compression")
    _invoke(p, ["/c", "/exe:" + algorithm], runner)


def restore_one(root, path, file_id, runner=None):
    p = literal_path(path)
    check_file(root, p, file_id, owned=True)
    if runner is None:
        require_ntfs(p)
        wof_state(p)  # fail closed on an unknown provider
    _invoke(p, ["/u"], runner)
    check_file(root, p, file_id, owned=True)
    if runner is None:
        # /u alone targets ordinary NTFS compression. WOF may still be present.
        if wof_state(p):
            check_file(root, p, file_id, owned=True)
            _invoke(p, ["/u", "/exe"], runner)
        after = check_file(root, p, file_id, owned=True)
        if wof_state(p) or attrs(after) & stat.FILE_ATTRIBUTE_COMPRESSED:
            raise OSError("Windows still reports compression after restore")
