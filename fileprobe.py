"""Read one regular file, hashing only the bytes of a checked observation."""

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import errno
import hashlib
import json
import os
from os import read as _read
from pathlib import Path
import stat
import sys
import time


__version__ = "0.2.0"
DEFAULT_BLOCK = 256 * 1024
MAX_BLOCK = 16 * 1024 * 1024
POLICIES = ("end", "midpoint", "block")


@dataclass(frozen=True)
class Stamp:
    device: int
    inode: int
    size: int
    mtime_ns: int
    ctime_ns: int | None


def _stamp(info):
    change = info.st_ctime_ns if sys.platform.startswith("linux") else None
    return Stamp(info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, change)


@dataclass(frozen=True)
class Observation:
    path: str
    status: str
    reason: str | None
    stamp: Stamp | None
    digest: str | None
    bytes_read: int
    checks: int
    elapsed_ns: int


class _Skip(Exception):
    pass


class _Change(Exception):
    pass


class RootChanged(RuntimeError):
    """The scan must stop. A file-level retry cannot repair its scope."""


@dataclass(frozen=True)
class RootGuard:
    path: Path
    stamp: Stamp

    def check(self, info: os.stat_result) -> None:
        if (not stat.S_ISDIR(info.st_mode) or
                (info.st_dev, info.st_ino) != (self.stamp.device, self.stamp.inode)):
            raise RootChanged("scan root replaced")


def _reject_link(info):
    if (stat.S_ISLNK(info.st_mode) or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise _Skip("link_or_reparse_point")


@contextmanager
def _parent(path, guard: RootGuard | None = None):
    """Walk without following directory links. Keep only the parent open."""
    if guard and (not path.parent.is_relative_to(guard.path) or ".." in path.parts):
        raise RootChanged("path outside scan root")
    if os.name == "nt":
        # Windows is for measurements in a trusted, local directory only.
        reserved = (any(os.path.isreserved(p) for p in path.parts[1:])
                    if hasattr(os.path, "isreserved") else path.is_reserved())
        if (len(path.drive) != 2 or not path.drive.endswith(":") or reserved or
                any(":" in p for p in path.parts[1:])):
            raise _Skip("unsupported_windows_path")
        for parent in reversed(path.parents):
            info = os.lstat(parent)
            _reject_link(info)
            if guard and parent == guard.path:
                guard.check(info)
            if not stat.S_ISDIR(info.st_mode):
                raise _Skip("not_directory")
        yield None
        return

    flags = (getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = os.open(path.anchor, flags)
    try:
        if guard and len(guard.path.parts) == 1:
            guard.check(os.fstat(fd))
        for depth, part in enumerate(path.parts[1:-1], 2):
            child = os.open(part, flags, dir_fd=fd)
            previous, fd = fd, child
            os.close(previous)
            if guard and depth == len(guard.path.parts):
                guard.check(os.fstat(fd))
        yield fd
    finally:
        os.close(fd)


def _entry(path, parent):
    info = os.lstat(path) if parent is None else os.stat(
        path.name, dir_fd=parent, follow_symlinks=False)
    _reject_link(info)
    if not stat.S_ISREG(info.st_mode):
        raise _Skip("not_regular")
    return _stamp(info)


@contextmanager
def _opened(path, guard: RootGuard | None = None):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if os.name != "nt":
        flags |= os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    with _parent(path, guard) as parent:
        expected = _entry(path, parent)
        try:
            fd = os.open(path, flags) if parent is None else os.open(
                path.name, flags, dir_fd=parent)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ELOOP, errno.ENOTDIR):
                raise _Change("entry_changed_before_open") from exc
            raise
        try:
            current = os.fstat(fd)
            if not stat.S_ISREG(current.st_mode) or _stamp(current) != expected:
                raise _Change("entry_changed_before_read")
            yield fd, expected
        finally:
            os.close(fd)


def _revalidate_path(path, expected, guard: RootGuard | None = None):
    try:
        with _parent(path, guard) as parent:
            if _entry(path, parent) != expected:
                raise _Change("entry_changed")
    except (_Skip, FileNotFoundError, NotADirectoryError) as exc:
        raise _Change("entry_lost_or_replaced") from exc


def observe(path, *, policy="end", block_size=DEFAULT_BLOCK,
            expected: Stamp | None = None, guard: RootGuard | None = None) -> Observation:
    """Check the file before and after the read. Optional checks can stop it early."""
    if policy not in POLICIES:
        raise ValueError("unknown check policy")
    if type(block_size) is not int or not 1 <= block_size <= MAX_BLOCK:
        raise ValueError(f"block_size must be between 1 and {MAX_BLOCK} bytes")

    start = time.perf_counter_ns()
    name = os.fsdecode(path)
    total = checks = 0
    stamp = reason = digest = None
    status = "ok"
    try:
        source = Path(name)
        if ".." in source.parts or "\x00" in name:
            raise _Skip("unsupported_path")
        source = source.absolute()
        if not source.name:
            raise _Skip("not_regular")
        with _opened(source, guard) as (fd, stamp):
            if expected is not None and stamp != expected:
                raise _Change("stale_inventory")
            hasher = hashlib.sha256()
            while total < stamp.size:
                boundary = min(total + block_size, stamp.size)
                while total < boundary:
                    chunk = _read(fd, boundary - total)
                    if not chunk:
                        raise _Change("early_eof")
                    total += len(chunk)
                    hasher.update(chunk)
                if total == stamp.size:
                    break
                if policy == "block" or (
                    policy == "midpoint" and not checks and total * 2 >= stamp.size
                ):
                    checks += 1
                    if _stamp(os.fstat(fd)) != stamp:
                        raise _Change("metadata_changed_during_read")

            # Bound work even if another writer is appending indefinitely.
            total += len(_read(fd, 1))
            checks += 1
            final = _stamp(os.fstat(fd))
            if total != stamp.size:
                raise _Change("grew_past_expected_eof")
            if final != stamp:
                raise _Change("metadata_changed_at_end")
            _revalidate_path(source, stamp, guard)
        digest = hasher.hexdigest()
    except _Change as exc:
        status, reason = "changed", str(exc)
    except _Skip as exc:
        status, reason = "skipped", str(exc)
    except OSError as exc:
        status, reason = "error", errno.errorcode.get(exc.errno, "OS_ERROR")
    return Observation(name, status, reason, stamp, digest, total, checks,
                       time.perf_counter_ns() - start)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--policy", choices=POLICIES, default="end")
    parser.add_argument("--block-size", type=int, default=DEFAULT_BLOCK)
    parser.add_argument("paths", nargs="+", metavar="PATH")
    args = parser.parse_args(argv)
    if not 1 <= args.block_size <= MAX_BLOCK:
        parser.error(f"--block-size must be between 1 and {MAX_BLOCK}")
    results = [observe(p, policy=args.policy, block_size=args.block_size) for p in args.paths]
    complete = all(r.status == "ok" for r in results)
    print(json.dumps(dict(version=__version__, policy=args.policy, block_size=args.block_size,
                          complete=complete, results=[asdict(r) for r in results])))
    return 0 if complete else 3


if __name__ == "__main__":
    sys.exit(main())
