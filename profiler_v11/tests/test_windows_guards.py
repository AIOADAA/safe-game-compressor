"""Exercise Win32 policy decisions with a fake kernel boundary on every host."""

import ctypes
import importlib.util
import os
import sys
import unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import Mock, patch

from sgc_profiler._paths import Refused, attributes


class WindowsHandles(unittest.TestCase):
    def setUp(self):
        self.kernel = Mock()
        self.crt = Mock()
        self.crt.open_osfhandle.return_value = 75
        self.kernel.CreateFileW.return_value = 52
        self.kernel.GetFileInformationByHandle.side_effect = self.info
        self.kernel.GetFinalPathNameByHandleW.side_effect = self.final
        self.path = PureWindowsPath(r"C:\Games\Level.dat")
        self.final_name = "\\\\?\\" + str(self.path)
        self.flags = 0x80
        self.links = 1
        source = Path(__file__).parent.parent / "sgc_profiler" / "_windows.py"
        spec = importlib.util.spec_from_file_location("simulated_windows", source)
        self.win = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, msvcrt=self.crt), \
                patch.object(ctypes, "WinDLL", return_value=self.kernel, create=True):
            spec.loader.exec_module(self.win)

    def info(self, handle, pointer):
        value = ctypes.cast(pointer, ctypes.POINTER(self.win._Info)).contents
        value.attributes = self.flags
        value.links = self.links
        return 1

    def final(self, handle, buf, size, mode):
        buf.value = self.final_name
        return len(buf.value)

    def pin(self, directory=False):
        with patch.object(os, "O_BINARY", 0x8000, create=True), \
                patch.object(os, "O_NOINHERIT", 128, create=True):
            return self.win.pin(self.path, directory, attributes, Refused)

    def test_file_uses_open_existing_read_only_no_reparse(self):
        self.assertEqual(self.pin(), 75)
        self.kernel.CreateFileW.assert_called_once_with(
            str(self.path), 0x80000000, 1, None, 3, 0x00200000, None)
        self.crt.open_osfhandle.assert_called_once_with(52, 0x8080)
        self.kernel.CloseHandle.assert_not_called()

    def test_directory_open_with_backup_semantics(self):
        self.flags = 0x10
        self.assertEqual(self.pin(True), 52)
        self.kernel.CreateFileW.assert_called_once_with(
            str(self.path), 0x80, 1, None, 3, 0x02200000, None)
        self.crt.open_osfhandle.assert_not_called()

    def test_handle_reparse_refused(self):
        self.flags = 0x410
        with self.assertRaisesRegex(Refused, "link_reparse"):
            self.pin(True)
        self.kernel.CloseHandle.assert_called_once_with(52)
        self.crt.open_osfhandle.assert_not_called()

    def test_handle_multiple_links_refused(self):
        self.links = 2
        with self.assertRaisesRegex(Refused, "hardlink"):
            self.pin()
        self.kernel.CloseHandle.assert_called_once_with(52)

    def test_handle_hidden_refused(self):
        self.flags = 2
        with self.assertRaisesRegex(Refused, "hidden_system"):
            self.pin()
        self.kernel.CloseHandle.assert_called_once_with(52)

    def test_alias_mismatch(self):
        self.final_name = r"\\?\D:\Different\Level.dat"
        with self.assertRaisesRegex(Refused, "alias"):
            self.pin()
        self.crt.open_osfhandle.assert_not_called()
        self.kernel.CloseHandle.assert_called_once_with(52)

    def test_crt_failure_closes_native_handle(self):
        self.crt.open_osfhandle.side_effect = OSError("failed")
        with self.assertRaises(OSError):
            self.pin()
        self.kernel.CloseHandle.assert_called_once_with(52)

    def test_drive_policy(self):
        for code in range(7):
            self.kernel.GetDriveTypeW.return_value = code
            self.assertEqual(self.win.local_drive("C:\\"), code in {2, 3, 6})
