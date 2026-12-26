"""Publish one complete report outside the subject, with no overwrite fallback."""

from __future__ import annotations

import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass

from ._paths import Directory, Refused, directory, identity, literal


@dataclass(frozen=True, slots=True)
class _Target:
    parent: Directory
    name: str

    def _path(self, name):
        return name if self.parent.fd is not None else self.parent.path / name

    def _lstat(self, name):
        return os.stat(self._path(name), dir_fd=self.parent.fd, follow_symlinks=False)

    def _check_new(self):
        try:
            self._lstat(self.name)
        except FileNotFoundError:
            return
        raise FileExistsError("output exists")

    def publish(self, data: bytes) -> None:
        with directory(self.parent.path) as current:
            if current.chain != self.parent.chain:
                raise Refused("changed")
        self._check_new()
        tmp = ".sgc-" + os.urandom(16).hex() + ".tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        dfd = self.parent.fd
        fd = os.open(self._path(tmp), flags, 0o600, dir_fd=dfd)
        key = None
        try:
            try:
                key = identity(os.fstat(fd))
                view = memoryview(data)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("short write")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            staged = self._lstat(tmp)
            if (identity(staged) != key or not stat.S_ISREG(staged.st_mode)
                    or staged.st_nlink != 1 or staged.st_size != len(data)):
                raise Refused("changed")
            if os.name == "nt":
                # Windows rename fails if the destination already exists.
                os.rename(self._path(tmp), self._path(self.name))
                key = None
            else:
                # POSIX rename would clobber a destination created after _check_new.
                os.link(tmp, self.name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
        finally:
            if key is not None:
                try:
                    if identity(self._lstat(tmp)) == key:
                        os.unlink(self._path(tmp), dir_fd=dfd)
                except FileNotFoundError:
                    pass


@contextmanager
def destination(value, root: Directory):
    if value is None:
        yield None
        return
    raw = os.fspath(value)
    if not isinstance(raw, str) or raw.replace("\\", "/").endswith(("/", "/.")):
        raise Refused("unsafe_path")
    path = literal(raw)
    if not path.name or path.is_relative_to(root.path):
        raise Refused("inside_root")
    with directory(path.parent) as parent:
        if root.chain[-1] in parent.chain:
            raise Refused("inside_root")
        target = _Target(parent, path.name)
        target._check_new()
        yield target
