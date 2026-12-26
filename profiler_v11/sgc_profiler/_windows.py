"""Windows-only handle guards. No external libraries or child processes."""

import ctypes as c
import msvcrt
import os
from ctypes import wintypes as w

_kernel = c.WinDLL("kernel32", use_last_error=True)


def _api(name, result, *args):
    call = getattr(_kernel, name)
    call.argtypes = args
    call.restype = result
    return call


_create = _api("CreateFileW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID,
               w.DWORD, w.DWORD, w.HANDLE)
close = _api("CloseHandle", w.BOOL, w.HANDLE)
_drive = _api("GetDriveTypeW", w.UINT, w.LPCWSTR)
_final = _api("GetFinalPathNameByHandleW", w.DWORD, w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD)
_attrs = _api("GetFileAttributesW", w.DWORD, w.LPCWSTR)


class _Info(c.Structure):
    _fields_ = [
        ("attributes", w.DWORD), ("created", w.FILETIME), ("accessed", w.FILETIME),
        ("written", w.FILETIME), ("volume", w.DWORD), ("size_hi", w.DWORD),
        ("size_lo", w.DWORD), ("links", w.DWORD), ("index_hi", w.DWORD),
        ("index_lo", w.DWORD),
    ]


_info = _api("GetFileInformationByHandle", w.BOOL, w.HANDLE, c.POINTER(_Info))


def local_drive(anchor):
    return _drive(anchor) in (2, 3, 6)  # removable, fixed, RAM disk


def attributes(path):
    value = _attrs(str(path))
    if value == 0xFFFFFFFF:
        raise c.WinError(c.get_last_error())
    return value


def pin(path, directory, check_attributes, refuse):
    """Open the component itself, keep it pinned without share-write/delete."""
    flags = 0x00200000  # FILE_FLAG_OPEN_REPARSE_POINT
    if directory:
        flags |= 0x02000000  # FILE_FLAG_BACKUP_SEMANTICS
    # FILE_READ_ATTRIBUTES on directories keeps rename-atomic temp output working; GENERIC_READ on files.
    handle = _create(str(path), 0x80 if directory else 0x80000000, 1, None, 3, flags, None)
    if handle == w.HANDLE(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        info = _Info()
        if not _info(handle, c.byref(info)):
            raise c.WinError(c.get_last_error())
        check_attributes(info.attributes, anchor=not path.name)
        if bool(info.attributes & 0x10) != directory:
            raise refuse("type")
        if not directory and info.links != 1:
            raise refuse("hardlink")
        buf = c.create_unicode_buffer(32768)
        n = _final(handle, buf, len(buf), 0)
        if not 0 < n < len(buf):
            raise c.WinError(c.get_last_error())
        if buf.value.casefold() != ("\\\\?\\" + str(path)).casefold():
            raise refuse("alias")
        if directory:
            return handle
        # Ownership of the native handle transfers to the CRT file descriptor.
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        close(handle)
        raise
