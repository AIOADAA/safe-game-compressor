"""Integration and unit tests. Never call the real compressor on any OS."""
from __future__ import annotations

import ctypes
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import subprocess
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from safe_game_compressor import cli, discovery, engine, journal, safety, webui, windows
from safe_game_compressor.engine import IntegrityError, analyze_folder, compress_folder
from safe_game_compressor.journal import Journal, restore_session
from safe_game_compressor.safety import Category as C
from safe_game_compressor.safety import classify_file


class Case(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(t.cleanup)
        self.base = Path(t.name)
        self.root = self.base / "Game Data"
        self.root.mkdir()
        self.db = self.base / "state/.sgc_journal.sqlite3"
        self.journal = Journal(self.db)
        self.calls = []
        # An unexpected call to the real executable is always a test error.
        guard = patch("subprocess.run", side_effect=AssertionError("real process launch"))
        self.launch = guard.start()
        self.addCleanup(guard.stop)

    def file(self, name="level.raw", size=65536, char=b"X"):
        p = self.root / name
        p.parent.mkdir(exist_ok=True, parents=True)
        p.write_bytes(char * size)
        return p

    def run_ok(self, args, **kwargs):
        self.calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, b"", b"")

    def apply(self, runner=None, **opts):
        return compress_folder(self.root, runner=runner or self.run_ok,
                               journal_path=self.db, dry_run=False, **opts)

    def restore(self, sid, runner=None):
        return restore_session(sid, runner or self.run_ok, journal_path=self.db, dry_run=False)

    def link(self, link, target):
        try:
            link.symlink_to(target, target_is_directory=target.is_dir())
        except OSError as exc:
            self.skipTest(f"Symlink privilege unavailable: {exc}")


class Discovery(Case):
    def vdf(self, text):
        p = self.base / "libraryfolders.vdf"
        p.write_text(text, encoding="utf-8")
        return discovery.parse_libraryfolders(p)

    def test_modern_vdf_and_nested_apps(self):
        paths = self.vdf('''"libraryfolders" { "0" { "path" "A" "apps" {"1" "2"} }
                         "1" { "path" "Game Library" } }''')
        self.assertEqual(paths, [Path("A"), Path("Game Library")])

    def test_legacy_vdf_and_comments(self):
        self.assertEqual(self.vdf('\ufeff"LibraryFolders" { // Hi\n "TimeNextStatsReport" "5" '
                                  '"1" "A" "2" "B" }'), [Path("A"), Path("B")])

    def test_windows_escapes(self):
        self.assertEqual(self.vdf(r'"LibraryFolders" { "1" "D:\\More Games\\steam" }'),
                         [Path(r"D:\More Games\steam")])

    def test_vdf_preserves_unrecognized_escapes(self):
        self.assertEqual(discovery.parse_vdf(r'path "C:\test\new"')["path"], r"C:\test\new")

    def test_quoted_strings_braces_and_escaped_quotes(self):
        self.assertEqual(discovery.parse_vdf(r'name "A \"B\" {x} //y"')["name"], 'A "B" {x} //y')

    def test_missing_and_malformed_vdf(self):
        self.assertEqual(discovery.parse_libraryfolders(self.base / "none"), [])
        for text in ('"LibraryFolders" {', '"a" "unterminated', "a", "{", "}", 'a { key }'):
            with self.subTest(text=text):
                self.assertEqual(self.vdf(text), [])

    def test_manifest_game_name_and_fallback(self):
        steam = self.base / "Steam"
        apps = steam / "steamapps"
        extra = self.base / "Extra"
        (apps / "common/alpha").mkdir(parents=True)
        (extra / "steamapps/common/Bravo").mkdir(parents=True)
        (apps / "appmanifest_1.acf").write_text('AppState { name "A game" installdir Alpha }')
        (apps / "appmanifest_3.acf").write_text('broken')
        (apps / "libraryfolders.vdf").write_text('LibraryFolders { 1 { path "' + extra.as_posix() + '" } }')
        data = discovery.discover_games(steam_roots=[steam], nexon_roots=[], epic_roots=[],
                                        epic_manifests=self.base / "none")
        self.assertEqual([(g["source"], g["name"]) for g in data], [("Steam", "A game"), ("Steam", "Bravo")])

    def test_nexon_epic_custom_and_deduplication(self):
        nx = self.base / "Nexon"
        ep = self.base / "Epic"
        (nx / "Title N").mkdir(parents=True)
        (ep / "Title E").mkdir(parents=True)
        (self.base / "one.item").write_text(json.dumps({"InstallLocation": str(ep / "Title E"),
                                                       "DisplayName": "Epic game"}))
        data = discovery.discover_games(steam_roots=[], nexon_roots=[nx], epic_roots=[ep],
                                        custom_paths=[self.root, self.root], epic_manifests=self.base)
        self.assertEqual({(g["source"],g["name"]) for g in data},
                         {("Nexon","Title N"), ("Epic","Epic game"), ("Custom","Game Data")})

    def test_unsafe_install_dir_is_never_followed(self):
        p = self.base / "steamapps"
        (p / "common").mkdir(parents=True)
        (p / "appmanifest_9.acf").write_text('AppState { name bad installdir "../../Game Data" }')
        self.assertEqual(discovery.discover_games(steam_roots=[self.base], nexon_roots=[],
                         epic_roots=[], epic_manifests=self.base / "none"), [])


class Exclusions(Case):
    def test_conservative_anticheat_boundaries(self):
        for name in ("ＥａｓｙＡｎｔｉＣｈｅａｔ.raw", "battl.eye.raw", "ricochet_sound.raw",
                     "Game-Guard/assets/level.raw"):
            with self.subTest(name=name):
                self.assertEqual(classify_file(self.file(name)), C.SKIP_ANTICHEAT)
        self.assertEqual(classify_file(self.file("strings.raw")), C.COMPRESS)

    def test_all_anticheat_segments_and_names(self):
        markers = ["EasyAntiCheat", "BattlEye", "VANGUARD", "Riot Vanguard", "nProtect",
                   "GameGuard", "NGS", "Nexon Game Security", "XIGNCODE", "PunkBuster",
                   "FACEIT", "EQU8", "Ricochet", "EAAntiCheat", "mhyprot", "ace-base", "anticheat"]
        for marker in markers:
            with self.subTest(marker=marker):
                self.assertEqual(classify_file(self.file(marker + "/safe.raw")), C.SKIP_ANTICHEAT)
                self.assertEqual(classify_file(self.file(marker.swapcase() + "_service64.dll")), C.SKIP_ANTICHEAT)

    def test_variant_anticheat_filenames(self):
        for name in ("Easy_Anti-Cheat_EOS.exe", "game_guard.des", "RiotVanguard.dat",
                     "NGS64.bin", "ea_anti_cheat.sys", "XIGNCODE3/data.pak", "my-NGS.dat"):
            with self.subTest(name=name):
                self.assertEqual(classify_file(self.file(name)), C.SKIP_ANTICHEAT)

    def test_settings_is_not_ngs(self):
        self.assertEqual(classify_file(self.file("settings/strings.json")), C.COMPRESS)

    def test_executables_and_bin(self):
        for ext in ["exe", "dll", "sys", "drv", "ocx", "asi", "pyd", "msi", "scr", "cpl", "efi", "cat", "mui", "bin", "com", "cmd", "ps1"]:
            with self.subTest(ext=ext):
                self.assertEqual(classify_file(self.file("data." + ext.upper())), C.SKIP_EXECUTABLE)
        self.assertEqual(classify_file(self.file("small.bin", 10)), C.SKIP_EXECUTABLE)

    def test_renamed_executable(self):
        self.assertEqual(classify_file(self.file("asset.dat", 50000, b"MZ")), C.SKIP_EXECUTABLE)

    def test_all_precompressed(self):
        for ext in ["mp4", "mkv", "avi", "mov", "webm", "bik", "bk2", "ogg", "mp3", "flac", "aac", "m4a", "zip", "7z", "rar", "gz", "xz", "zst", "lz4", "wem", "bnk", "usm", "upx", "jpg", "jpeg", "png", "webp"]:
            with self.subTest(ext=ext):
                self.assertEqual(classify_file(self.file("data." + ext.upper())), C.SKIP_PRECOMPRESSED)

    def test_threshold_boundary(self):
        self.assertEqual(classify_file(self.file()), C.COMPRESS)
        small = self.file("a.xml", 65535)
        self.assertEqual(classify_file(small), C.SKIP_TOO_SMALL)
        self.assertEqual(classify_file(small, 65535), C.COMPRESS)

    def test_link_and_dangling_link(self):
        for name, target in [("a.raw", self.file()), ("b.raw", self.base / "missing")]:
            path = self.root / name
            self.link(path, target)
            self.assertEqual(classify_file(path), C.SKIP_LINK)

    def test_linked_directory_not_traversed(self):
        external = self.base / "other"
        external.mkdir()
        (external / "A.raw").write_bytes(b"z" * 70000)
        self.link(self.root / "linked", external)
        r = self.apply()
        self.assertEqual(r["categories"]["SKIP_LINK"]["count"], 1)
        self.assertFalse(self.calls)
        with self.assertRaises(ValueError):
            analyze_folder(self.root / "linked")

    def test_hardlink_pair(self):
        p = self.file()
        os.link(p, self.root / "second.raw")
        self.assertEqual(self.apply()["categories"]["SKIP_LINK"]["count"], 2)
        self.assertFalse(self.calls)

    def test_reparse_hidden_system_and_compressed_attributes(self):
        p = self.file()
        for attr, expect in [(stat.FILE_ATTRIBUTE_REPARSE_POINT, C.SKIP_LINK),
                             (stat.FILE_ATTRIBUTE_SYSTEM, C.SKIP_SYSTEM_OR_HIDDEN),
                             (stat.FILE_ATTRIBUTE_HIDDEN, C.SKIP_SYSTEM_OR_HIDDEN),
                             (stat.FILE_ATTRIBUTE_COMPRESSED, C.SKIP_PRECOMPRESSED)]:
            fake = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=1, st_file_attributes=attr)
            with self.subTest(attr=attr):
                self.assertEqual(classify_file(p, _walk_stat=fake), expect)

    def test_hidden_parent(self):
        p = self.file(".config/asset.txt")
        self.assertEqual(classify_file(p), C.SKIP_SYSTEM_OR_HIDDEN)
        self.assertEqual(self.apply()["planned_files"], 0)

    def test_system_folders(self):
        for part in ("WINDOWS", "Program Files/WindowsApps", "$Recycle.Bin", "System Volume Information"):
            with self.subTest(part=part):
                p = self.file(part + "/asset.dat")
                self.assertEqual(classify_file(p), C.SKIP_SYSTEM_OR_HIDDEN)
                with self.assertRaises(ValueError):
                    analyze_folder(p.parent)
        self.assertFalse(self.apply()["planned_files"])

    def test_invalid_win32_spellings(self):
        for name in (r"\\server\share\file", r"\\?\C:\game", "A:ads", "file.exe.",
                     "f.raw ", "foo*", "data?", "NUL.dat", "COM1", "b|c", "safe:stream"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                safety.literal_path(name)

    def test_traversal_and_escape(self):
        outside = self.base / "other.raw"
        outside.write_bytes(b"x" * 70000)
        self.assertEqual(classify_file(outside, root=self.root), C.SKIP_SYSTEM_OR_HIDDEN)
        with self.assertRaises(ValueError):
            analyze_folder(self.root / ".." / "Game Data")
        with self.assertRaises(ValueError):
            analyze_folder(self.root.anchor)

    def test_missing_path_fails_closed(self):
        self.assertEqual(classify_file(self.root / "gone.raw"), C.SKIP_SYSTEM_OR_HIDDEN)
        with self.assertRaises(OSError):
            analyze_folder(self.base / "gone")


class Planning(Case):
    def test_directstorage_nested_case_insensitive(self):
        self.file()
        for marker in ("dStorage.DLL", "DSTORAGECORE.dll"):
            with self.subTest(marker=marker):
                p = self.file("sub/other/" + marker, 20)
                r = analyze_folder(self.root, max_files=1, algorithm="lzx")
                self.assertIs(r["directstorage_warning"], True)
                self.assertIn("XPRESS16K", r["warnings"][0])
                self.assertIn("SKIP", r["warnings"][0])
                p.unlink()

    def test_directstorage_in_excluded_subtree(self):
        self.file("BattlEye/dstorage.dll")
        self.assertTrue(analyze_folder(self.root)["directstorage_warning"])

    def test_no_directstorage_false_positive(self):
        self.file("dstorage.dll.txt")
        self.assertFalse(analyze_folder(self.root)["directstorage_warning"])

    def test_breakdown_balances(self):
        for name in ("texture.raw", "audio.wem", "module.dll", "EQU8/data.raw", ".hidden"):
            self.file(name)
        self.file("tiny", 4)
        r = analyze_folder(self.root)
        self.assertEqual(set(r["categories"]), {c.value for c in C})
        self.assertEqual(sum(x["bytes"] for x in r["categories"].values()), 65536 * 5 + 4)
        self.assertEqual(sum(x["count"] for x in r["categories"].values()), 6)
        self.assertEqual(r["planned_files"], 1)
        self.assertEqual(r["estimated_savings_bytes"], engine.estimate_savings("texture.raw", 65536))

    def test_estimates_bounded_and_algorithm_dependent(self):
        for suffix in ["uasset", "umap", "upk", "raw", "bmp", "wav", "tga", "xml", "json", "log", "txt", "pak"]:
            name = "x." + suffix
            self.assertIn("." + suffix, engine.SAVINGS)
            self.assertTrue(0 < engine.estimate_savings(name, 100000)
                            <= engine.estimate_savings(name, 100000, "lzx") < 100000)
        self.assertLess(engine.estimate_savings("x.pak", 100000), engine.estimate_savings("x.txt", 100000))
        self.assertIn("estimate", analyze_folder(self.root)["estimate_notice"])

    def test_dry_run_default_no_writes(self):
        self.file()
        r = compress_folder(self.root, runner=self.run_ok, journal_path=self.db)
        self.assertTrue(r["dry_run"])
        self.assertIsNone(r["session_id"])
        self.assertFalse(self.db.parent.exists())
        self.assertFalse(self.calls)

    def test_bounded_preview_and_max_files(self):
        for name in ("0.dll", "a.raw", "b.raw", "c.raw"):
            self.file(name)
        r = self.apply(max_files=2, preview_limit=1)
        self.assertEqual((len(self.calls), r["planned_bytes"]), (2, 131072))
        self.assertEqual(len(r["preview"]), 1)
        self.assertEqual(r["preview"][0]["path"], "a.raw")
        self.assertEqual(r["categories"]["COMPRESS"]["count"], 3)

    def test_zero_cap_does_nothing(self):
        self.file()
        self.assertEqual(self.apply(max_files=0)["compressed"], 0)
        self.assertFalse(self.db.exists())

    def test_invalid_settings(self):
        for opts in ({"algorithm": "LZX & bad"}, {"min_size_bytes": -1}, {"max_files": -1},
                     {"max_files": True}, {"verify_sha256": "off"}, {"dry_run": 0}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                compress_folder(self.root, **opts)

    def test_stale_preview_rejected(self):
        p = self.file()
        r = analyze_folder(self.root)
        p.write_bytes(b"y" * 70000)
        with self.assertRaisesRegex(ValueError, "changed"):
            self.apply(expected_fingerprint=r["fingerprint"])
        self.assertFalse(self.calls)

    def test_cancellation_during_scan(self):
        stop = threading.Event()
        stop.set()
        self.assertTrue(self.apply(cancel=stop)["cancelled"])
        self.assertFalse(self.db.exists())

    def test_cancel_between_files_and_progress(self):
        self.file()
        self.file("more.dat")
        stop = threading.Event()
        events = []

        def progress(event):
            events.append(event)
            if event["phase"] == "compression":
                stop.set()
        result = self.apply(cancel=stop, progress=progress)
        self.assertTrue(result["cancelled"])
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(events[-1]["completed"], 1)
        self.assertEqual(self.journal.list_sessions()[0]["status"], "CANCELLED")

    def test_read_failure_blocks_apply(self):
        self.file()
        with patch("os.scandir", side_effect=PermissionError("scan denied")):
            self.assertIn("scan denied", analyze_folder(self.root)["scan_errors"][0])
            with self.assertRaisesRegex(ValueError, "Incomplete"):
                self.apply()
        self.assertFalse(self.calls)


class Execution(Case):
    @unittest.skipUnless(os.name == "nt", "Windows volume checks")
    def test_native_preflight_refuses_system_directory_and_volume(self):
        self.file()
        def system_dir(buf, size):
            buf.value = str(Path(windows.COMPACT).parent)
            return len(buf.value)

        with patch.object(windows, "_function", return_value=lambda buf, size: 1), \
                self.assertRaisesRegex(OSError, "system directory"):
            compress_folder(self.root, dry_run=False, journal_path=self.db)
        with patch.object(windows, "_function", side_effect=[system_dir, Mock(return_value=1),
                                                             Mock(return_value=4)]), \
                self.assertRaisesRegex(OSError, "local disk"):
            compress_folder(self.root, dry_run=False, journal_path=self.db)
        self.launch.assert_not_called()
        self.assertFalse(self.db.exists())

    def test_flags_xpress_and_literal_shell_metacharacters(self):
        p = self.file("part & (a) %PATH% !.dat")
        self.apply()
        args, kwargs = self.calls[0]
        self.assertEqual(args, [r"C:\Windows\system32\compact.exe", "/c", "/exe:xpress16k", "/q", str(p)])
        self.assertIs(kwargs["shell"], False)
        self.assertEqual(kwargs["timeout"], 300)
        self.assertTrue(kwargs["capture_output"])
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)

    def test_lzx_exact_arguments(self):
        p = self.file("한글 자료.pak")
        self.apply(algorithm="lzx")
        self.assertEqual(self.calls[0][0], [windows.COMPACT, "/c", "/exe:lzx", "/q", str(p)])

    def test_nonzero_exit_captured(self):
        self.file()
        r = self.apply(runner=lambda args, **kw: subprocess.CompletedProcess(args, 5, b"", b"locked"))
        self.assertIn("exit 5: locked", r["errors"][0]["error"])
        self.assertEqual((r["failed"], r["compressed"]), (1, 0))
        self.assertIn("locked", self.journal.details(r["session_id"])["operations"][0]["error"])

    def test_timeout_captured(self):
        self.file()
        r = self.apply(Mock(side_effect=subprocess.TimeoutExpired(["compact"], 300)))
        self.assertEqual(r["failed"], 1)
        self.assertIn("timed out", r["errors"][0]["error"])
        self.assertEqual(self.journal.list_sessions()[0]["restorable"], 1)

    def test_native_refused_on_non_windows(self):
        self.file()
        with patch.object(windows.os, "name", "posix"), self.assertRaisesRegex(OSError, "Windows NTFS"):
            windows.require_ntfs(self.root)
        self.launch.assert_not_called()

    def test_portable_disk_size(self):
        p = self.file()
        self.assertGreaterEqual(windows.disk_size(p), 0)

    def test_win32_high_low_size_and_invalid_sentinel(self):
        def fake(path, high):
            high._obj.value = 1
            return 0xffffffff
        p = self.file()
        with patch.object(windows, "_function", return_value=fake), \
                patch.object(ctypes, "set_last_error", create=True), \
                patch.object(ctypes, "get_last_error", return_value=0, create=True), \
                patch.object(windows, "Path", return_value=p), patch.object(os, "name", "nt"):
            self.assertEqual(windows.disk_size(p), (1 << 33) - 1)

    def test_measured_disk_delta_is_not_estimate(self):
        self.file()
        with patch.object(windows, "disk_size", side_effect=[65536, 12000]):
            r = self.apply()
        self.assertEqual(r["saved_bytes"], 53536)
        self.assertNotEqual(r["estimated_savings_bytes"], r["saved_bytes"])

    def test_sha_pass(self):
        p = self.file()
        r = self.apply(verify_sha256=True)
        op = self.journal.details(r["session_id"])["operations"][0]
        self.assertEqual(op["sha256_before"], hashlib.sha256(p.read_bytes()).hexdigest())
        self.assertEqual(op["sha256_after"], op["sha256_before"])
        self.assertEqual(op["status"], "COMPRESSED")

    def test_sha_mismatch_stops_and_tries_rollback(self):
        p = self.file("a.raw")
        self.file("b.raw")

        def corrupt(args, **kw):
            if "/c" in args:
                p.write_bytes(b"y" * 65536)
            return self.run_ok(args, **kw)
        with self.assertRaises(IntegrityError) as caught:
            self.apply(corrupt, verify_sha256=True)
        self.assertIn("Bytes still differ", str(caught.exception))
        self.assertEqual([c[0][1] for c in self.calls], ["/c", "/u"])
        session = self.journal.details(caught.exception.report["session_id"])
        self.assertEqual(session["status"], "INTEGRITY_ALERT")
        op = session["operations"][0]
        self.assertNotEqual(op["sha256_before"], op["sha256_after"])
        self.assertEqual(op["status"], "ROLLBACK_FAILED")

    def test_sha_mismatch_and_rollback_failure(self):
        self.file()

        def fail(args, **kw):
            return subprocess.CompletedProcess(args, 1 if "/u" in args else 0, b"", b"busy")
        with patch.object(engine, "digest", side_effect=["aa", "bb"]), self.assertRaisesRegex(IntegrityError, "rollback failed"):
            self.apply(fail, verify_sha256=True)
        self.assertEqual(self.journal.list_sessions()[0]["restorable"], 1)

    def test_replaced_next_target_is_refused(self):
        self.file("a.raw")
        p = self.file("b.raw")

        def replace(args, **kw):
            p.rename(self.base / "old")
            p.write_bytes(b"y" * 65536)
            return self.run_ok(args, **kw)
        r = self.apply(replace)
        self.assertEqual((len(self.calls), r["failed"]), (1, 1))
        self.assertIn("identity", r["errors"][0]["error"])

    def test_native_noop_not_counted(self):
        self.file()
        with patch.object(windows, "require_ntfs"), patch.object(windows, "wof_state", return_value=False), \
                patch.object(subprocess, "run", side_effect=self.run_ok):
            r = compress_folder(self.root, dry_run=False, journal_path=self.db)
        self.assertEqual((r["compressed"], r["unchanged"]), (0, 1))
        self.assertEqual(self.journal.list_sessions()[0]["restorable"], 0)

    def test_native_preexisting_wof_never_claimed(self):
        self.file()
        with patch.object(windows, "require_ntfs"), patch.object(windows, "wof_state", return_value=True):
            r = compress_folder(self.root, dry_run=False, journal_path=self.db)
        self.assertEqual(r["failed"], 1)
        self.assertEqual(self.journal.list_sessions()[0]["restorable"], 0)
        self.launch.assert_not_called()

    def test_native_wof_restore_fallback(self):
        p = self.file()
        sid = self.apply()["session_id"]
        with patch.object(windows, "require_ntfs"), \
                patch.object(windows, "wof_state", side_effect=[True, True, False]), \
                patch.object(subprocess, "run", side_effect=self.run_ok):
            r = restore_session(sid, dry_run=False, journal_path=self.db)
        self.assertEqual(r["restored"], 1)
        self.assertEqual(self.calls[-2][0], [windows.COMPACT, "/u", "/q", str(p)])
        self.assertEqual(self.calls[-1][0], [windows.COMPACT, "/u", "/exe", "/q", str(p)])

    def test_native_restore_state_still_compressed(self):
        self.file()
        sid = self.apply()["session_id"]
        with patch.object(windows, "require_ntfs"), patch.object(windows, "wof_state", return_value=True), \
                patch.object(subprocess, "run", side_effect=self.run_ok):
            r = restore_session(sid, dry_run=False, journal_path=self.db)
        self.assertEqual((r["failed"], r["restored"]), (1, 0))


class Persistence(Case):
    def test_post_hash_read_failure_survives_reopen_and_mixed_restore(self):
        a, b = self.file("a.raw"), self.file("b.raw", char=b"B")
        self.file("c.raw")
        sha = journal.digest(a)
        with patch.object(engine, "digest", side_effect=[sha, sha, journal.digest(b), OSError("locked")]), \
                self.assertRaises(IntegrityError) as caught:
            self.apply(verify_sha256=True)
        sid = caught.exception.report["session_id"]
        self.assertEqual([args[-1] for args, _ in self.calls], [str(a), str(b)])
        reopened = Journal(self.db)
        summary = reopened.list_sessions()[0]
        self.assertEqual((summary["status"], summary["restorable"]), ("INTEGRITY_ALERT", 2))
        self.assertEqual(restore_session(sid, journal_path=self.db)["files"], [str(a), str(b)])
        with patch.object(journal, "digest", side_effect=[sha, OSError("still locked")]):
            report = self.restore(sid)
        self.assertEqual((report["restored"], report["failed"]), (1, 1))
        info = reopened.details(sid)
        self.assertEqual(info["status"], "PARTIAL_RESTORE")
        row = info["operations"][1]
        self.assertEqual(row["status"], "VERIFICATION_FAILED")
        self.assertIn("locked", row["error"])
        self.assertIn("still locked", row["restore_error"])
        self.assertEqual(reopened.list_sessions()[0]["restorable"], 1)
        with patch.object(windows, "require_ntfs"), patch.object(subprocess, "run", side_effect=self.run_ok), \
                patch.object(windows, "wof_state", side_effect=[True, False, False]) as wof:
            self.assertEqual(restore_session(sid, dry_run=False, journal_path=self.db)["restored"], 1)
        self.assertEqual(wof.call_count, 3)
        self.assertEqual(reopened.details(sid)["status"], "RESTORED")

    def test_verification_retry_refuses_changed_identity_and_bytes(self):
        p = self.file()
        with patch.object(engine, "digest", side_effect=[journal.digest(p), OSError("read")]), \
                self.assertRaises(IntegrityError) as caught:
            self.apply(verify_sha256=True)
        sid = caught.exception.report["session_id"]
        with patch.object(windows, "identity", return_value="different"):
            self.assertEqual(self.restore(sid)["failed"], 1)
        with patch.object(safety, "is_anticheat", return_value=True):
            self.assertEqual(self.restore(sid)["failed"], 1)
        self.assertEqual(len(self.calls), 1)
        p.write_bytes(b"changed")
        self.assertIn("Integrity alert", self.restore(sid)["errors"][0]["error"])
        with self.journal.writer(self.root) as db:
            self.journal.finish(db, sid, "RESTORED")
        self.assertEqual(self.journal.details(sid)["status"], "PARTIAL_RESTORE")
        self.assertEqual(self.journal.list_sessions()[0]["restorable"], 1)

    def test_stale_running_reconciliation_requires_writer(self):
        p = self.file()
        with self.journal.writer(self.root) as db:
            sid = self.journal.start(db, self.root, "xpress16k")
            self.journal.begin_file(db, sid, p, "id", 1, None, None, failure="preflight")
            self.assertEqual(restore_session(sid, journal_path=self.db)["planned"], 0)
            with self.assertRaises(OSError):
                self.restore(sid)
            self.assertEqual(self.journal.details(sid)["status"], "RUNNING")
        self.assertEqual(self.restore(sid)["planned"], 0)
        self.assertEqual(Journal(self.db).details(sid)["status"], "INTERRUPTED")
        self.assertFalse(self.calls)

    def test_crash_after_intent_or_final_row_commit(self):
        p = self.file()
        for state, expected, count in ((None, "INTERRUPTED", 0), ("PENDING", "INTERRUPTED", 1),
                                       ("COMPRESSED", "INTERRUPTED", 1), ("RESTORED", "RESTORED", 0),
                                       ("VERIFICATION_FAILED", "INTEGRITY_ALERT", 1)):
            with self.subTest(state=state):
                with self.journal.writer(self.root) as db:
                    sid = self.journal.start(db, self.root, "xpress16k")
                    if state:
                        self.journal.begin_file(db, sid, p, windows.identity(p.stat()), 1, 1, journal.digest(p))
                        self.journal.result(db, sid, p, state)
                with Journal(self.db).writer(self.root):
                    self.assertEqual(self.journal.details(sid)["status"], expected)
                self.assertEqual(restore_session(sid, journal_path=self.db)["planned"], count)

    def test_retry_after_last_restore_commit_only_repairs_summary(self):
        self.file()
        sid = self.apply()["session_id"]
        finish = Journal.finish

        def interrupt_summary(db, session_id, status):
            if status == "RESTORED":
                raise KeyboardInterrupt
            finish(db, session_id, status)

        with patch.object(Journal, "finish", side_effect=interrupt_summary), self.assertRaises(KeyboardInterrupt):
            self.restore(sid)
        self.assertEqual(self.restore(sid)["planned"], 0)
        self.assertEqual(self.journal.details(sid)["status"], "RESTORED")
        self.assertEqual(len(self.calls), 2)

    def assert_unsafe_journal(self):
        with patch.object(Path, "resolve", side_effect=AssertionError("resolved unsafe path")), \
                patch.object(sqlite3, "connect") as connect, self.assertRaisesRegex(ValueError, "Unsafe journal"), \
                self.journal.writer(self.root):
            self.fail("unsafe journal opened")
        connect.assert_not_called()
        self.launch.assert_not_called()

    def test_journal_parent_symlink_before_resolve(self):
        self.link(self.db.parent, self.root)
        self.assert_unsafe_journal()

    def test_journal_parent_reparse_before_resolve(self):
        original = Path.lstat
        st = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=safety.REPARSE)
        with patch.object(Path, "lstat", lambda p: st if p == self.db.parent else original(p)):
            self.assert_unsafe_journal()

    def test_journal_sidecar_hardlinks_before_resolve(self):
        self.db.parent.mkdir()
        target = self.file()
        for suffix in ("", ".lock", "-journal", "-wal", "-shm"):
            with self.subTest(suffix=suffix):
                link = Path(str(self.db) + suffix)
                link.hardlink_to(target)
                self.assert_unsafe_journal()
                link.unlink()

    def test_journal_sidecar_symlinks_before_resolve(self):
        self.db.parent.mkdir()
        target = self.file()
        for suffix in (".lock", "-journal", "-wal", "-shm"):
            link = Path(str(self.db) + suffix)
            self.link(link, target)
            self.assert_unsafe_journal()
            link.unlink()

    def test_empty_read_only_history(self):
        self.assertEqual(self.journal.list_sessions(), [])
        self.assertEqual(self.journal.export_json(), "[]")
        self.assertFalse(self.db.exists())

    def test_database_inside_game_refused(self):
        self.file()
        with self.assertRaisesRegex(ValueError, "outside"):
            compress_folder(self.root, dry_run=False, runner=self.run_ok, journal_path=self.root / "bad.db")
        self.assertFalse(self.calls)

    def test_symlinked_journal_refused(self):
        self.db.parent.mkdir()
        self.link(self.db, self.file())
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse(self.calls)

    def test_session_persistence_and_json(self):
        p = self.file()
        r = self.apply(verify_sha256=True)
        self.assertEqual(Journal(self.db).list_sessions()[0]["session_id"], r["session_id"])
        op = json.loads(self.journal.export_json())[0]["operations"][0]
        self.assertEqual(op["file_path"], str(p))
        self.assertEqual(op["logical_bytes"], 65536)
        for key in ["created_at", "updated_at", "game_path", "algorithm", "disk_before", "disk_after", "sha256_before", "sha256_after", "status", "error"]:
            self.assertIn(key, op)

    def test_durable_intent_precedes_process(self):
        self.file()

        def inspect(args, **kw):
            pending = json.loads(self.journal.export_json())[0]["operations"][0]
            self.assertEqual(pending["status"], "PENDING")
            return self.run_ok(args, **kw)
        self.apply(inspect)
        self.assertEqual(self.journal.list_sessions()[0]["status"], "COMPLETED")

    def test_interruption_leaves_recovery_target(self):
        self.file()
        with self.assertRaises(KeyboardInterrupt):
            self.apply(Mock(side_effect=KeyboardInterrupt()))
        session = self.journal.list_sessions()[0]
        self.assertEqual((session["status"], session["restorable"]), ("INTERRUPTED", 1))
        self.assertEqual(self.restore(session["session_id"])["restored"], 1)

    def test_writer_lock(self):
        with self.journal.writer(self.root), self.assertRaises(OSError), Journal(self.db).writer(self.root):
            self.fail("second writer acquired the lock")

    def test_restore_preview_default(self):
        self.file()
        sid = self.apply()["session_id"]
        r = restore_session(sid, runner=self.run_ok, journal_path=self.db)
        self.assertEqual((r["planned"], r["restored"], len(self.calls)), (1, 0, 1))

    def test_full_restore_idempotent(self):
        self.file("a.raw")
        self.file("b.dat")
        sid = self.apply(verify_sha256=True)["session_id"]
        r = self.restore(sid)
        self.assertEqual((r["restored"], r["failed"]), (2, 0))
        for args, kwargs in self.calls[2:]:
            self.assertEqual(args[1:3], ["/u", "/q"])
            self.assertIs(kwargs["shell"], False)
        self.assertEqual(self.restore(sid)["planned"], 0)
        self.assertEqual(len(self.calls), 4)
        self.assertTrue(all(o["status"] == "RESTORED" for o in self.journal.details(sid)["operations"]))

    def test_partial_restore_and_retry(self):
        self.file("a.raw")
        self.file("b.raw")
        sid = self.apply()["session_id"]

        def partial(args, **kw):
            return subprocess.CompletedProcess(args, int(args[-1].endswith("b.raw")), b"", b"locked")
        r = self.restore(sid, partial)
        self.assertEqual((r["restored"], r["failed"]), (1, 1))
        self.assertEqual(self.journal.list_sessions()[0]["status"], "PARTIAL_RESTORE")
        self.assertEqual(self.restore(sid)["restored"], 1)
        self.assertEqual(self.journal.list_sessions()[0]["status"], "RESTORED")

    def test_missing_restore_file(self):
        p = self.file()
        sid = self.apply()["session_id"]
        p.unlink()
        self.assertEqual(self.restore(sid)["failed"], 1)
        self.assertEqual(len(self.calls), 1)

    def test_refuses_unsafe_journal_target(self):
        self.file()
        sid = self.apply()["session_id"]
        outside = self.base / "other.dat"
        outside.write_bytes(b"x" * 65536)
        db = sqlite3.connect(self.db)
        with db:
            db.execute("UPDATE operations SET file_path=?,file_id=?",
                       (str(outside), windows.identity(outside.stat())))
        db.close()
        self.assertEqual(self.restore(sid)["failed"], 1)
        self.assertEqual(len(self.calls), 1)

    def test_unknown_session_rejected(self):
        with self.assertRaises(ValueError):
            self.restore("unknown")


class CommandLine(Case):
    def invoke(self, *args):
        output = io.StringIO()
        with patch.object(journal, "default_path", return_value=self.db), \
                redirect_stdout(output), redirect_stderr(output):
            code = cli.main(list(args))
        return code, output.getvalue()

    def test_argument_defaults(self):
        args = cli.parser().parse_args(["compress", str(self.root)])
        self.assertFalse(args.apply)
        self.assertEqual(args.algo, "xpress16k")
        self.assertEqual(args.min_size_bytes, 65536)
        self.assertEqual(cli.parser().parse_args(["webui"]).port, 8765)

    def test_reject_abbreviated_apply_and_bad_algo(self):
        for flags in (["--app"], ["--algo", "lzma"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                cli.parser().parse_args(["compress", str(self.root), *flags])

    def test_cli_default_dry_run(self):
        self.file()
        code, out = self.invoke("compress", str(self.root), "--algo", "lzx", "--json")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["dry_run"])
        self.assertFalse(self.db.exists())
        self.launch.assert_not_called()

    def test_cli_explicit_apply_forwarded(self):
        with patch.object(cli, "compress_folder", return_value={}) as fn:
            code, _ = self.invoke("compress", str(self.root), "--apply", "--verify-sha256", "--json")
        self.assertEqual(code, 0)
        self.assertIs(fn.call_args.kwargs["dry_run"], False)
        self.assertIs(fn.call_args.kwargs["verify_sha256"], True)

    def test_cli_restore_dry_run(self):
        self.file()
        sid = self.apply()["session_id"]
        code, out = self.invoke("restore", sid, "--json")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["dry_run"])
        self.assertEqual(len(self.calls), 1)

    def test_cli_sessions_and_export(self):
        self.file()
        sid = self.apply()["session_id"]
        self.assertEqual(json.loads(self.invoke("sessions", "--json")[1])[0]["session_id"], sid)
        data = json.loads(self.invoke("sessions", "--export", sid)[1])
        self.assertEqual(data["operations"][0]["status"], "COMPRESSED")

    def test_cli_analysis_and_custom_scan(self):
        self.file()
        self.assertIn("DRY RUN", self.invoke("analyze", str(self.root))[1])
        with patch.object(discovery, "_steam_roots", return_value=[]):
            results = json.loads(self.invoke("scan", "--custom", str(self.root), "--json")[1])
        self.assertIn(str(self.root), [game["path"] for game in results])

    def test_cli_bad_path_json(self):
        code, out = self.invoke("analyze", str(self.root / "missing"), "--json")
        self.assertEqual(code, 2)
        self.assertIn("error", json.loads(out))


class HTTP(Case):
    def setUp(self):
        super().setUp()
        self.httpd = webui.Server(0, journal_path=self.db, runner=self.run_ok)
        self.thread = threading.Thread(target=self.httpd.serve_forever, args=(0.01,), daemon=True)
        self.thread.start()
        self.addCleanup(self.shutdown)
        self.port = self.httpd.server_port

    def shutdown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(2)

    def request(self, path, data=None, *, host=None, token="AUTO", origin=None,
                content_type="application/json", raw=None, auth="AUTO"):
        con = HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        use_auth = self.httpd.auth_token if auth == "AUTO" else auth
        if use_auth is not None:
            headers["Authorization"] = f"Bearer {use_auth}"
        use_token = self.httpd.csrf_token if token == "AUTO" else token
        if use_token is not None:
            headers["X-CSRF-Token"] = use_token
        if origin is not None:
            headers["Origin"] = origin
        send = data is not None or raw is not None
        if send:
            headers["Content-Type"] = content_type
        try:
            con.request("POST" if send else "GET", path, headers=headers,
                        body=raw if raw is not None else (json.dumps(data) if send else None))
            response = con.getresponse()
            buf = response.read().decode()
            value = json.loads(buf) if response.headers.get_content_type() == "application/json" else buf
            return response.status, value, response.headers
        finally:
            con.close()

    def test_loopback_and_security_headers(self):
        self.assertEqual(self.httpd.server_address[0], "127.0.0.1")
        code, page, headers = self.request("/")
        self.assertEqual(code, 200)
        self.assertIn(self.httpd.csrf_token, page)
        self.assertNotIn(self.httpd.auth_token, page)
        self.assertEqual(self.request("/", auth=None)[0], 401)
        self.assertEqual(self.request("/api/sessions", auth=None)[0], 401)
        self.assertEqual(self.request("/api/analyze", {}, auth=None)[0], 401)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("https://", page)
        self.assertNotIn("innerHTML", page)
        self.assertIn('id="modal"', page)

    def test_final_body_read_expires_before_action(self):
        with patch.object(webui, "time") as clock, patch.object(self.httpd, "action") as action:
            clock.monotonic.side_effect = [0, 1, self.httpd.request_deadline_s + 1]
            self.assertEqual(self.request("/api/pick", {})[0], 408)
            action.assert_not_called()

    def test_ambiguous_auth_and_json_rejected_before_dispatch(self):
        with patch.object(self.httpd, "action") as action:
            for tail in ("&auth=", "&auth=second", "&other="):
                code, _, headers = self.request(f"/?auth={self.httpd.auth_token}{tail}", auth=None)
                self.assertEqual(code, 401)
                self.assertNotIn("Set-Cookie", headers)
            for raw in (b'{"apply":false,"apply":true}', b'{"nested":{"x":1,"x":2}}', b'{'):
                self.assertEqual(self.request("/api/compress", raw=raw)[0], 400)
            action.assert_not_called()

    def test_strict_session_ids(self):
        sid = "a" * 32
        with patch.object(Journal, "details") as details, patch.object(webui, "restore_session") as restore:
            for bad in ("", sid.upper(), "g" * 32, sid[:-1], "extra/" + sid, sid + "/extra"):
                self.assertEqual(self.request("/api/session/" + bad)[0], 400)
                self.assertEqual(self.request("/api/restore", {"apply": True, "session_id": bad})[0], 400)
            details.assert_not_called()
            restore.assert_not_called()

    def test_duplicate_headers_never_dispatch(self):
        host = f"127.0.0.1:{self.port}"
        headers = {"Host": host, "Origin": "http://" + host, "X-CSRF-Token": self.httpd.csrf_token}
        with patch.object(self.httpd, "action") as action:
            for duplicate in headers:
                con = HTTPConnection("127.0.0.1", self.port, timeout=5)
                try:
                    con.putrequest("POST", "/api/pick", skip_host=True)
                    for key, value in headers.items():
                        con.putheader(key, value)
                    con.putheader(duplicate, headers[duplicate])
                    con.putheader("Authorization", "Bearer " + self.httpd.auth_token)
                    con.putheader("Content-Type", "application/json")
                    con.putheader("Content-Length", "2")
                    con.endheaders(b"{}")
                    self.assertEqual(con.getresponse().status, 403)
                finally:
                    con.close()
            action.assert_not_called()

    def test_cookie_only_valid_for_issuing_server(self):
        _, _, headers = self.request(f"/?auth={self.httpd.auth_token}", auth=None)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        with webui.Server(0, journal_path=self.db, runner=self.run_ok) as other:
            thread = threading.Thread(target=other.handle_request, daemon=True)
            thread.start()
            for port, expected in ((self.port, 200), (other.server_port, 401)):
                con = HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    con.request("GET", "/api/sessions", headers={"Cookie": cookie})
                    self.assertEqual(con.getresponse().status, expected)
                finally:
                    con.close()
            thread.join(2)

    def test_auth_query_cookie_and_stale_op_cancel(self):
        code, _, headers = self.request(f"/?auth={self.httpd.auth_token}", auth=None)
        self.assertEqual(code, 303)
        self.assertIn("sgc_auth=", headers["Set-Cookie"])
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        # Stale cancel without matching op_id MUST NOT succeed or arm cancellation
        c_code, c_body, _ = self.request("/api/cancel", {"op_id": "stale-op-id"})
        self.assertEqual(c_code, 200)
        self.assertIs(c_body["requested"], False)

    def test_localhost_valid(self):
        for host in ("127.0.0.1", "localhost", f"localhost:{self.port}"):
            with self.subTest(host=host):
                self.assertEqual(self.request("/api/sessions",host=host)[0], 200)

    def test_bad_host_get_and_post(self):
        for host in ("localhost.example", "127.0.0.1.evil", "127.0.0.1:1", "0.0.0.0", "example.org"):
            with self.subTest(host=host):
                self.assertEqual(self.request("/", host=host)[0], 403)
                self.assertEqual(self.request("/api/analyze", {}, host=host)[0], 403)

    def test_wrong_origin_despite_token(self):
        self.assertEqual(self.request("/api/analyze", {}, origin="http://example.org")[0], 403)

    def test_missing_and_wrong_csrf_all_posts(self):
        for action in ("analyze", "compress", "restore", "cancel", "pick"):
            for token in (None, "bad"):
                with self.subTest(action=action, token=token):
                    self.assertEqual(self.request("/api/" + action, {}, token=token)[0], 403)

    def test_invalid_body(self):
        self.assertEqual(self.request("/api/analyze", {}, content_type="text/plain")[0], 415)
        self.assertEqual(self.request("/api/analyze", raw=b"not json")[0], 400)
        self.assertEqual(self.request("/api/analyze", [1])[0], 400)
        self.assertEqual(self.request("/api/analyze", raw=b"x" * 70000)[0], 413)
        self.assertEqual(self.request("/api/analyze", {"path": ""})[0], 400)

    def test_http_analyze_read_only(self):
        self.file()
        self.file("sub/dstoragecore.dll")
        code, result, _ = self.request("/api/analyze", {"path": str(self.root)})
        self.assertEqual(code, 200)
        self.assertTrue(result["directstorage_warning"])
        self.assertEqual(result["planned_files"], 1)
        self.assertIn("preview_id", result)
        self.assertFalse(self.db.exists())
        self.assertFalse(self.calls)

    def test_sessions_http(self):
        self.assertEqual(self.request("/api/sessions")[1], {"sessions": []})
        self.file()
        sid = self.apply()["session_id"]
        self.assertEqual(self.request("/api/sessions")[1]["sessions"][0]["session_id"], sid)
        self.assertEqual(self.request("/api/session/" + sid)[1]["operations"][0]["status"], "COMPRESSED")

    def test_unknown_endpoint_and_no_get_mutations(self):
        for route in ("/api/restore", "/api/compress", "/not-found"):
            self.assertEqual(self.request(route)[0], 404)

    def test_explicit_true_and_preview_required(self):
        self.file()
        for data in ({}, {"apply": "true"}, {"apply": 1}, {"apply": True}):
            self.assertEqual(self.request("/api/compress", data)[0], 400)
        self.assertEqual(self.request("/api/restore", {"session_id": "a"*32})[0], 400)
        self.assertFalse(self.calls)

    def test_http_stale_preview(self):
        self.file()
        key = self.request("/api/analyze", {"path": str(self.root)})[1]["preview_id"]
        self.file("new.raw")
        code, msg, _ = self.request("/api/compress", {"preview_id": key, "apply": True})
        self.assertEqual(code, 400)
        self.assertIn("changed", msg["error"])
        self.assertFalse(self.calls)

    def test_e2e_discovery_preview_apply_history_restore(self):
        self.file("Textures/a.raw")
        self.file("Textures/b.uasset")
        self.file("bin/game.exe")
        self.file("EASYANTICHEAT/secret.dat")
        self.file("audio.ogg")
        self.file("small.txt", 55)
        self.file("Sub/dstorage.dll")
        games = discovery.discover_games(steam_roots=[], nexon_roots=[], epic_roots=[],
                                          custom_paths=[self.root], epic_manifests=self.base / "none")
        html = self.request("/")[1]
        token = re.search(r'name="csrf-token" content="([a-f0-9]+)"', html)[1]
        data = {"path": games[0]["path"], "algorithm": "xpress16k"}
        code, r, _ = self.request("/api/analyze", data, token=token)
        self.assertEqual((code, r["total_files"], r["planned_files"]), (200, 7, 2))
        self.assertTrue(r["directstorage_warning"])
        send = {"preview_id": r["preview_id"], "apply": True, "verify_sha256": True}
        code, applied, _ = self.request("/api/compress", send, token=token)
        self.assertEqual((code, applied["compressed"]), (200, 2))
        self.assertEqual(self.request("/api/compress", send, token=token)[0], 400)
        session = self.request("/api/sessions")[1]["sessions"][0]
        self.assertEqual(session["session_id"], applied["session_id"])
        self.assertEqual(session["restorable"], 2)
        code, r, _ = self.request("/api/restore", {"session_id": session["session_id"], "apply": True})
        self.assertEqual((code, r["restored"], r["failed"]), (200, 2, 0))
        self.assertEqual([args[1] for args, kw in self.calls], ["/c", "/c", "/u", "/u"])
        self.assertTrue(all(Path(args[-1]).parent.name == "Textures" for args, kw in self.calls))
        self.assertEqual(self.request("/api/sessions")[1]["sessions"][0]["status"], "RESTORED")


class Guardrails(Case):
    def test_custom_manifest(self):
        (self.root / "appmanifest_42.acf").write_text('AppState { name "Custom title" installdir "Game Data" }')
        found = discovery.discover_games(custom_paths=[self.root], steam_roots=[], nexon_roots=[],
                                         epic_roots=[], epic_manifests=self.base / "none")
        self.assertEqual(found[0]["name"], "Custom title")

    def test_wof_precheck_failed_has_no_recovery_claim(self):
        self.file()
        with patch.object(windows, "require_ntfs"), \
                patch.object(windows, "wof_state", side_effect=OSError("query failed")):
            r = compress_folder(self.root, dry_run=False, journal_path=self.db)
        self.assertEqual(r["failed"], 1)
        self.assertEqual(self.journal.list_sessions()[0]["restorable"], 0)
        self.assertEqual(self.journal.details(r["session_id"])["operations"][0]["status"], "FAILED")
        self.launch.assert_not_called()

    def test_hash_mismatch_after_manual_restore(self):
        p = self.file()
        sid = self.apply(verify_sha256=True)["session_id"]
        p.write_bytes(b"z"*65536)
        r = self.restore(sid)
        self.assertEqual(r["failed"], 1)
        self.assertIn("Integrity alert", r["errors"][0]["error"])

    def test_a_owned_wof_tag_does_not_allow_junctions(self):
        p = self.file()
        meta = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=1, st_size=65536,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                               st_reparse_tag=safety.WOF_TAG)
        self.assertEqual(classify_file(p, _walk_stat=meta), C.SKIP_LINK)
        self.assertEqual(classify_file(p, _walk_stat=meta, _owned_wof=True), C.COMPRESS)
        meta.st_reparse_tag = 0xa0000003
        self.assertEqual(classify_file(p, _walk_stat=meta, _owned_wof=True), C.SKIP_LINK)

    def test_changed_target_size_during_hash(self):
        p = self.file()

        def changed(path):
            p.write_bytes(b"y"*70000)
            return journal.digest(p)
        with patch.object(engine, "digest", side_effect=changed):
            result = self.apply(verify_sha256=True)
        self.assertEqual((result["failed"], len(self.calls)), (1, 0))
        self.assertIn("changed", result["errors"][0]["error"])

    def test_hash_failure_does_not_start_compact(self):
        self.file()
        with patch.object(engine, "digest", side_effect=PermissionError("denied")):
            r = self.apply(verify_sha256=True)
        self.assertEqual(r["failed"], 1)
        self.assertFalse(self.calls)
        self.assertEqual(self.journal.list_sessions()[0]["restorable"], 0)

    def test_windows_wof_provider_query(self):
        def provider(value, external=True):
            def query(path, flag, kind, *_):
                flag._obj.value = external
                kind._obj.value = value
                return 0
            return query
        with patch.object(windows, "_function", return_value=provider(2)):
            self.assertTrue(windows.wof_state(self.root))
        with patch.object(windows, "_function", return_value=provider(0, False)):
            self.assertFalse(windows.wof_state(self.root))
        with patch.object(windows, "_function", return_value=provider(1)), self.assertRaises(OSError):
            windows.wof_state(self.root)

    def test_cli_cancel_signal(self):
        import signal
        old = signal.getsignal(signal.SIGINT)
        with redirect_stderr(io.StringIO()), cli._cancel_on_interrupt() as flag:
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
            self.assertTrue(flag.is_set())
        self.assertEqual(signal.getsignal(signal.SIGINT), old)

    def test_bounded_preview_handles_many_files(self):
        for i in range(210):
            self.file(f"small_{i}.raw", 12)
        events = []
        result = analyze_folder(self.root, progress=events.append, preview_limit=10)
        self.assertEqual((result["total_files"],len(result["preview"])), (210,10))
        self.assertEqual([e["scanned"] for e in events], [200,210])

    def test_cancellation_during_fingerprint_recheck(self):
        self.file()
        stop = threading.Event()
        stop.set()
        r = self.apply(cancel=stop, expected_fingerprint="old")
        self.assertTrue(r["cancelled"])
        self.assertFalse(self.calls)


class AdditionalSafety(Case):
    def test_directstorage_link_name_warns_without_following(self):
        self.link(self.root / "dstoragecore.dll", self.base / "missing")
        result = self.apply()
        self.assertTrue(result["directstorage_warning"])
        self.assertEqual(result["categories"]["SKIP_LINK"]["count"], 1)
        self.assertFalse(self.calls)

    def test_hard_link_added_before_restore_is_refused(self):
        original = self.file()
        sid = self.apply()["session_id"]
        os.link(original, self.base / "new-name.dll")
        r = self.restore(sid)
        self.assertEqual((r["failed"], len(self.calls)), (1, 1))
        self.assertIn("SKIP_LINK", r["errors"][0]["error"])

    def test_win32_size_api_last_error(self):
        p = self.file()
        with (
            patch.object(windows, "_function", return_value=Mock(return_value=0xffffffff)),
            patch.object(ctypes, "set_last_error", create=True),
            patch.object(ctypes, "get_last_error", return_value=5, create=True),
            patch.object(ctypes, "WinError", return_value=OSError("denied"), create=True),
            patch.object(windows, "Path", return_value=p),
            patch.object(os, "name", "nt"),
            self.assertRaisesRegex(OSError, "denied"),
        ):
            windows.disk_size(p)

    def test_legacy_restored_session_with_verification_failed_is_reconciled(self):
        with self.journal.writer(self.root) as db:
            sid_mixed = journal.Journal.start(db, str(self.root), "xpress16k")
            journal.Journal.begin_file(db, sid_mixed, "a.bin", "id1", 10, 10, None)
            journal.Journal.result(db, sid_mixed, "a.bin", "RESTORED")
            journal.Journal.begin_file(db, sid_mixed, "b.bin", "id2", 10, 10, None)
            journal.Journal.result(db, sid_mixed, "b.bin", "VERIFICATION_FAILED", error="read failed")
            db.execute("UPDATE sessions SET status='RESTORED' WHERE session_id=?", (sid_mixed,))

            sid_only = journal.Journal.start(db, str(self.root), "xpress16k")
            journal.Journal.begin_file(db, sid_only, "c.bin", "id3", 10, 10, None)
            journal.Journal.result(db, sid_only, "c.bin", "VERIFICATION_FAILED", error="read failed")
            db.execute("UPDATE sessions SET status='RESTORED' WHERE session_id=?", (sid_only,))

        with self.journal.writer(self.root):
            pass
        sessions = {s["session_id"]: s for s in self.journal.list_sessions()}
        self.assertEqual(sessions[sid_mixed]["status"], "PARTIAL_RESTORE")
        self.assertEqual(sessions[sid_mixed]["restorable"], 1)
        self.assertEqual(sessions[sid_only]["status"], "INTEGRITY_ALERT")
        self.assertEqual(sessions[sid_only]["restorable"], 1)


if __name__ == "__main__":
    unittest.main()


class Wave2Part2Hardening(Case):
    def test_engine_dir_entry_budget_reports_incomplete_scan(self):
        for i in range(5):
            self.file(f"asset_{i}.dat", 65536)
        _, _, report = engine._plan(
            self.root, "xpress16k", 65536, None, None, None, 10, max_dir_entries=2
        )
        self.assertTrue(any("budget exceeded" in e for e in report["scan_errors"]))

    def test_macho_universal_little_endian_skipped(self):
        p = self.root / "renamed_fat.dat"
        p.write_bytes(b"\xbe\xba\xfe\xca" + (2).to_bytes(4, "little") + b"\x00" * 65536)
        self.assertEqual(safety.classify_file(p, min_size_bytes=0), safety.Category.SKIP_EXECUTABLE)
        java_cls = self.root / "fake_class.dat"
        java_cls.write_bytes(b"\xca\xfe\xba\xbe" + (61).to_bytes(4, "big") + b"\x00" * 65536)
        self.assertEqual(safety.classify_file(java_cls, min_size_bytes=0), safety.Category.COMPRESS)

    def test_webui_max_workers_cap(self):
        import socket
        httpd = webui.Server(0, journal_path=self.db, runner=self.run_ok, max_workers=1)
        t = threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True)
        t.start()
        try:
            s1 = socket.create_connection(("127.0.0.1", httpd.server_port), timeout=2)
            s1.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Hold: ")
            import time
            time.sleep(0.05)
            s2 = socket.create_connection(("127.0.0.1", httpd.server_port), timeout=2)
            s2.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            resp2 = s2.recv(512)
            self.assertIn(b"503", resp2)
            s1.close()
            s2.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(2)
