"""Regression tests for Wave 5 Dual-Key Adversarial Audit fixes."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from safe_game_compressor import discovery, engine, journal, safety


class Wave5AuditRegressions(unittest.TestCase):
    def test_w5_macho_64bit_fat_binary_skipped(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as td:
            root = Path(td)
            for magic, order in ((b"\xca\xfe\xba\xbf", "big"), (b"\xbf\xba\xfe\xca", "little")):
                f = root / f"asset_{magic.hex()}.dat"
                f.write_bytes(magic + (2).to_bytes(4, order) + b"\x00" * 2048)
                cat = safety.classify_file(f, min_size_bytes=16, root=root)
                self.assertEqual(cat, safety.Category.SKIP_EXECUTABLE)

    def test_w5_discovery_preserves_distinct_posix_case_paths(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as td:
            vdf = Path(td) / "libraryfolders.vdf"
            vdf.write_text(
                '"libraryfolders"\n{\n  "0" { "path" "/mnt/Games" }\n  "1" { "path" "/mnt/games" }\n}\n',
                encoding="utf-8",
            )
            with patch.object(os.path, "normcase", side_effect=lambda p: p), patch.object(os.path, "normpath", side_effect=lambda p: p):
                libs = discovery.parse_libraryfolders(vdf)
            self.assertEqual(len(libs), 2)

    def test_w5_global_budget_exhaustion_stops_outer_loop(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as td:
            root = Path(td)
            for i in range(5):
                sub = root / f"d{i}"
                sub.mkdir()
                (sub / "a.dat").write_bytes(b"x" * 2048)
            _, _, report = engine._plan(root, "xpress16k", 16, None, None, None, 10, max_dir_entries=100, max_scan_entries=2)
            budget_errs = [e for e in report["scan_errors"] if "total scan entry budget exceeded" in e]
            self.assertEqual(len(budget_errs), 1)


if __name__ == "__main__":
    unittest.main()
