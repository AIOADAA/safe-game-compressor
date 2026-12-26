import contextlib
import io
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from sgc_profiler import benchmark, reporters
from sgc_profiler._output import destination
from sgc_profiler._paths import directory
from tests.support import GameCase


class Cli(GameCase):
    def test_help(self):
        result = self.invoke("profile", "--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("--max-samples-mb", result.stdout)

    def test_default_text(self):
        self.asset()
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("HIGH_GAIN", result.stdout)

    def test_json_stdout(self):
        self.asset()
        result = self.cli("--format", "json", "--max-files", 1, "--max-samples-mb", "0.01",
                          "--max-bytes-per-file", 500)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["coverage"]["bytes_read"], 500)
        self.assertEqual(result.stderr, "")

    def test_new_report_each_format(self):
        self.asset()
        report = self.scan()
        for fmt in reporters.FORMATS:
            target = self.base / ("report." + fmt)
            result = self.cli("--format", fmt, "--output", target)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(target.read_bytes(), reporters.render(report, fmt).encode())

    def test_usage_exit_2(self):
        for args in (("--format", "private"), ("--max-files", 0), ("--max-samples-mb", -1),
                     ("--max-files", "1e9"), ("--max-bytes-per-file", 20000000)):
            result = self.cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("private", result.stderr)

    def test_bad_roots_exit_2(self):
        for root in ("../private", "//private/share", "private:stream", "private/NUL.txt"):
            result = self.invoke("profile", root)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("private", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_missing_root_exit_1(self):
        result = self.invoke("profile", self.base / "private-nonexistent")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("private", result.stderr)

    def test_partial_error_exit_1(self):
        self.asset()
        out, err = io.StringIO(), io.StringIO()
        with patch("os.read", side_effect=OSError("private")), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = benchmark.main(["profile", str(self.game), "--format", "json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["coverage"]["io_errors"], 1)
        self.assertNotIn("private", out.getvalue() + err.getvalue())

    def test_output_below_game_exit_2(self):
        self.asset("child/index.dat")
        for dest in (self.game / "a.json", self.game / "child" / "b.json"):
            result = self.cli("--output", dest)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(dest.exists())

    def test_output_bad_spellings_exit_2(self):
        for path in ("../report.txt", r"\\host\share\result", "NUL.txt", "name:stream"):
            self.assertEqual(self.cli("--output", path).returncode, 2)

    def test_output_missing_parent_no_mkdir(self):
        path = self.base / "missing" / "result"
        self.assertEqual(self.cli("--output", path).returncode, 1)
        self.assertFalse(path.parent.exists())

    def test_cli_existing_kept(self):
        target = self.base / "existing.txt"
        target.write_bytes(b"keep me")
        result = self.cli("--output", target)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(target.read_bytes(), b"keep me")
        self.assertFalse(list(self.base.glob(".sgc-*")))

    def test_output_via_symlink_to_game(self):
        alias = self.base / "alias"
        self.link(alias, self.game, True)
        result = self.cli("--output", alias / "result")
        self.assertEqual(result.returncode, 2)
        self.assertFalse(list(self.game.iterdir()))

    def test_existing_symlink_file(self):
        p = self.asset()
        link = self.base / "report"
        self.link(link, p)
        original = p.read_bytes()
        self.assertEqual(self.cli("--output", link).returncode, 1)
        self.assertTrue(link.is_symlink())
        self.assertEqual(p.read_bytes(), original)


class AtomicOutput(GameCase):
    def setUp(self):
        super().setUp()
        self.result = self.base / "out.txt"

    def publish(self, data=b"finished\n"):
        with directory(self.game) as parent, destination(self.result, parent) as target:
            target.publish(data)

    def clean(self):
        self.assertEqual(list(self.base.glob(".sgc-*")), [])

    def test_exclusive_temp_mode(self):
        with patch("os.open", wraps=os.open) as op:
            self.publish()
        flags = [c.args[1] for c in op.call_args_list if c.args[1] & os.O_CREAT]
        self.assertEqual(len(flags), 1)
        self.assertTrue(flags[0] & os.O_EXCL)
        self.assertFalse(flags[0] & os.O_TRUNC)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.result.stat().st_mode) & 0o077, 0)
        self.clean()

    def test_short_writes_complete_before_publication(self):
        raw_write = os.write

        def short(fd, data):
            self.assertFalse(self.result.exists())
            return raw_write(fd, data[:2])

        with patch("os.write", short):
            self.publish()
        self.assertEqual(self.result.read_bytes(), b"finished\n")
        self.clean()

    def test_fsync_failure(self):
        with patch("os.fsync", side_effect=OSError("failed")), self.assertRaises(OSError):
            self.publish()
        self.assertFalse(self.result.exists())
        self.clean()

    def test_zero_write(self):
        with patch("os.write", return_value=0), self.assertRaises(OSError):
            self.publish()
        self.assertFalse(self.result.exists())
        self.clean()

    def test_interruption(self):
        with patch("os.write", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.publish()
        self.assertFalse(self.result.exists())
        self.clean()

    def test_race_at_publication_never_overwrites(self):
        operation = "rename" if os.name == "nt" else "link"
        original = getattr(os, operation)

        def compete(*args, **kwargs):
            self.result.write_bytes(b"other process")
            return original(*args, **kwargs)

        with patch.object(os, operation, compete), self.assertRaises(FileExistsError):
            self.publish()
        self.assertEqual(self.result.read_bytes(), b"other process")
        self.clean()

    def test_no_unsafe_fallback(self):
        name = "os.rename" if os.name == "nt" else "os.link"
        with patch(name, side_effect=OSError("unsupported")), self.assertRaises(OSError):
            self.publish()
        self.assertFalse(self.result.exists())
        self.clean()

    def test_temp_collision(self):
        temp = self.base / (".sgc-" + "00" * 16 + ".tmp")
        temp.write_bytes(b"other job")
        with patch("os.urandom", return_value=bytes(16)), self.assertRaises(FileExistsError):
            self.publish()
        self.assertEqual(temp.read_bytes(), b"other job")
        self.assertFalse(self.result.exists())

    def test_competing_writers(self):
        def write(i):
            try:
                self.publish(bytes([i]) * 16384)
                return i
            except FileExistsError:
                return None

        with ThreadPoolExecutor(4) as pool:
            winners = [x for x in pool.map(write, range(8)) if x is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.result.read_bytes(), bytes([winners[0]]) * 16384)
        self.clean()

    def test_hardlinked_target(self):
        asset = self.asset()
        original = asset.read_bytes()
        os.link(asset, self.result)
        with self.assertRaises(FileExistsError):
            self.publish()
        self.assertEqual(asset.read_bytes(), original)
        self.clean()
