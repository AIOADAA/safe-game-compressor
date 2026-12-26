import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sgc_profiler.benchmark import profile_directory


class GameCase(unittest.TestCase):
    def setUp(self):
        # A system temp path can have hidden components on Windows.
        self.td = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(self.td.cleanup)
        self.base = Path(self.td.name).absolute()
        self.game = self.base / "Example Game"
        self.game.mkdir()

    def asset(self, name="level.dat", data=b"tiles" * 2048):
        path = self.game / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(data)
        return path

    def scan(self, **kwargs):
        return profile_directory(self.game, **kwargs)

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-B", "-m", "sgc_profiler", *map(str, args)],
                              capture_output=True, text=True, timeout=20, check=False)

    def cli(self, *args):
        return self.invoke("profile", self.game, *args)

    def link(self, link, target, is_dir=False):
        try:
            os.symlink(target, link, target_is_directory=is_dir)
        except (NotImplementedError, OSError) as e:
            if os.name == "nt" and getattr(e, "winerror", None) == 1314:
                self.skipTest("Windows symlink privilege required")
            raise
