import os
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from sgc_profiler import _paths as paths
from sgc_profiler.benchmark import profile_directory
from sgc_profiler.estimator import Refused, estimate_file
from tests.support import GameCase


class PathPolicy(unittest.TestCase):
    def deny(self, *items):
        for item in items:
            with self.subTest(item=item), self.assertRaises(Refused):
                paths.literal(item)

    def test_unc_variants(self):
        self.deny(r"\\host\share\file", "//server/share", r"/\share\asset", "///host/a")

    def test_win32_namespaces(self):
        self.deny(r"\\?\C:\games", r"\\.\PhysicalDrive0", r"\??\C:\Games", r"\\?\UNC\host\share")

    def test_ads(self):
        self.deny("game/level:meta", "file::$DATA", "sub:d/a", "level：stream")

    def test_traversal(self):
        self.deny("../g", "./assets/../game", r"safe\..\unsafe", "a/．．/b")

    def test_reserved_names(self):
        self.deny("NUL", "sub/PrN.txt", "con.foo.bar", "AuX .txt", "conIN$", "clock$.ini",
                  "com0.log", "lpt9.raw", "COM¹.bmp", "LPT²", "COM³", "cOnOut$")

    def test_drive_relative(self):
        self.deny("D:abc", "C:", "C:..")

    def test_path_complexity(self):
        self.deny("a/" * 130 + "data", "b" * 32768)

    def test_empty_and_malformed(self):
        self.deny("", " ", "foo. ", "bar.", "bad\nline", "abc\x00", "q?x", "star*", "z|s",
                  "control\u202e", "data<1>", "quote\"here", b"bytes")

    def test_anti_cheat_marker_variants(self):
        self.deny("EasyAntiCheat_EOS/x", "Battle-Eye/x", "vanguard/data", "XIGN_CODE3",
                  "GameGuard", "NProtect", "Ricochet", "Riot Vanguard", "EA Anti-Cheat",
                  "NGS_01", "EAC/data", "EACLauncher", "mhyprot2", "ace-base", "BEservice",
                  "Nexon Game Security", "PunkBuster", "FaceIt", "EQU8")

    def test_valid_names_near_false_positives(self):
        for name in ("settings", "strings", "CONTEXT.txt", "contacts", "game.001", "맵 데이터"):
            paths.component(name)

    def test_protected_names(self):
        self.deny(".git/asset", "hidden/.data", "System Volume Information", "$Recycle.Bin",
                  "Windows/System32", "desktop.ini", "WindowsApps")

    def test_regular_file_flag_refusals(self):
        for flag, reason in ((0x2, "hidden_system"), (0x4, "hidden_system"),
                             (0x400, "link_reparse"), (0x1000, "offline"), (0x400000, "offline")):
            st = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=1, st_file_attributes=flag)
            with self.subTest(flag=flag), self.assertRaisesRegex(Refused, reason):
                paths.inspect(st)

    def test_reparse_tag_without_flag(self):
        st = SimpleNamespace(st_mode=stat.S_IFDIR, st_nlink=3, st_reparse_tag=0x80000017)
        with self.assertRaisesRegex(Refused, "link_reparse"):
            paths.inspect(st)

    def test_special_device(self):
        for mode in (stat.S_IFIFO, stat.S_IFCHR, stat.S_IFSOCK, stat.S_IFBLK):
            with self.assertRaisesRegex(Refused, "special"):
                paths.inspect(SimpleNamespace(st_mode=mode))

    def test_root_volume_refused(self):
        with self.assertRaises(Refused):
            profile_directory(os.path.abspath(os.sep))


class TreeSafety(GameCase):
    def test_link_file(self):
        p = self.asset()
        link = self.game / "alias.dat"
        self.link(link, p)
        with self.assertRaisesRegex(Refused, "link_reparse"):
            estimate_file(link)
        self.assertEqual(self.scan()["summary"]["files"], 1)

    def test_link_to_external_dir(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "private.dat").write_bytes(bytes(2048))
        self.link(self.game / "portal", outside, True)
        with patch("os.read", side_effect=AssertionError("outside read")):
            report = self.scan()
        self.assertEqual(report["coverage"]["refusals"], {"link_reparse": 1})
        self.assertEqual(report["summary"]["files"], 0)

    def test_link_root(self):
        alias = self.base / "alias"
        self.link(alias, self.game, True)
        with self.assertRaises(Refused):
            profile_directory(alias)

    def test_link_ancestor_of_requested_file(self):
        self.asset("data/test.txt")
        alias = self.base / "ancestor"
        self.link(alias, self.game, True)
        with self.assertRaises(Refused):
            estimate_file(alias / "data" / "test.txt")
        with self.assertRaises(Refused):
            profile_directory(alias / "data")

    def test_broken_symlink(self):
        self.link(self.game / "missing", self.base / "absent")
        self.assertEqual(self.scan()["coverage"]["refusals"], {"link_reparse": 1})

    def test_hardlink_external(self):
        original = self.asset()
        os.link(original, self.base / "other.txt")
        with self.assertRaisesRegex(Refused, "hardlink"):
            estimate_file(original)
        self.assertEqual(self.scan()["coverage"]["bytes_read"], 0)

    def test_hidden_and_anticheat_directories_pruned(self):
        self.asset("Anti_Cheat/nested/x.dat")
        self.asset(".hidden/other.dat")
        self.asset(".secret")
        self.asset("level.bak")
        report = self.scan()
        self.assertEqual(report["summary"]["files"], 1)
        self.assertEqual(report["coverage"]["directories_scanned"], 1)
        self.assertEqual(report["coverage"]["refusals"], {"anti_cheat": 1, "hidden_system": 2})

    def test_executable_extension_before_reads(self):
        for suffix in (".exe", ".Dll", ".SYS", ".ps1", ".LNK"):
            self.asset("renamed" + suffix)
        self.assertEqual(self.scan()["coverage"]["bytes_read"], 0)

    def test_refuse_non_directory_root(self):
        with self.assertRaises(Refused):
            profile_directory(self.asset())

    def test_real_fifo_or_equivalent(self):
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.game / "pipe")
            self.assertEqual(self.scan()["coverage"]["refusals"], {"special": 1})
        else:
            with self.assertRaisesRegex(Refused, "special"):
                paths.inspect(SimpleNamespace(st_mode=stat.S_IFIFO))

    def test_file_swap_before_open(self):
        path = self.asset()
        with paths.directory(self.game) as parent:
            expected = parent.child_stat(path.name)
            path.rename(self.game / "old")
            self.asset(data=b"x" * 8192)
            with patch("os.read", side_effect=AssertionError("mismatched identity read")):
                with self.assertRaisesRegex(Refused, "changed"):
                    with paths.open_asset(parent, path.name, expected):
                        self.fail("replaced file accepted")

    def test_directory_swap_to_link(self):
        self.asset("dir/file")
        other = self.base / "outside"
        other.mkdir()
        with paths.directory(self.game) as parent:
            st = parent.child_stat("dir")
            (self.game / "dir").rename(self.game / "old")
            self.link(self.game / "dir", other, True)
            with self.assertRaises((OSError, Refused)):
                with parent.child_dir("dir", st):
                    self.fail("link followed")

    def test_changed_metadata_after_read(self):
        original = paths.Directory.child_stat
        sequence = [False, True]

        def changed(parent, name):
            st = original(parent, name)
            if sequence.pop(0):
                return SimpleNamespace(st_mode=st.st_mode, st_nlink=st.st_nlink,
                                       st_size=st.st_size + 1, st_dev=st.st_dev,
                                       st_ino=st.st_ino, st_mtime_ns=st.st_mtime_ns)
            return st

        self.asset()
        with patch.object(paths.Directory, "child_stat", changed):
            result = self.scan()
        self.assertEqual(result["coverage"]["refusals"], {"changed": 1})
        self.assertEqual(result["summary"]["files"], 0)
        self.assertGreater(result["coverage"]["bytes_read"], 0)

    def test_no_writable_descriptors_or_mutation(self):
        self.asset("levels/test.dat")
        self.asset("movie.ogg", b"music" * 500)
        self.asset(".hidden")
        before = self.snapshot()
        flags = []
        real_open = os.open

        def watched(p, mode, *args, **kwargs):
            flags.append(mode)
            return real_open(p, mode, *args, **kwargs)

        with patch("os.open", watched), patch("os.write", side_effect=AssertionError("write")):
            self.assertEqual(self.scan()["summary"]["files"], 2)
        forbidden = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        self.assertFalse(any(flag & forbidden for flag in flags))
        self.assertEqual(before, self.snapshot())

    def snapshot(self):
        return {p: (p.stat().st_mtime_ns, p.stat().st_mode, p.read_bytes() if p.is_file() else None)
                for p in [self.game, *self.game.rglob("*")]}
