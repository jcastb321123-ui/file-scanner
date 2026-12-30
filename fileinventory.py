"""Discover physical files under one root without opening file contents."""
import argparse
from collections import defaultdict
from dataclasses import asdict, dataclass, replace
import errno
import json
import os
from pathlib import Path
import stat
import sys
from typing import Iterable

from fileprobe import Stamp, _parent, _Skip, _stamp

__version__ = "0.2.0"
PathArg = str | os.PathLike[str]


@dataclass(frozen=True)
class Entry:
    path: str
    kind: str
    status: str
    reason: str | None = None
    stamp: Stamp | None = None


@dataclass(frozen=True)
class Identity:
    stamp: Stamp
    paths: tuple[str, ...]


@dataclass(frozen=True)
class Inventory:
    root: str
    root_ok: bool
    complete: bool
    excluded_directories: tuple[str, ...]
    entries: tuple[Entry, ...]
    identities: tuple[Identity, ...]
    logical_bytes: int
    root_stamp: Stamp | None = None


def _lookup(path: Path) -> os.stat_result:
    if not path.name:
        return os.lstat(path)
    with _parent(path) as parent:
        if parent is None:
            return os.lstat(path)
        return os.stat(path.name, dir_fd=parent, follow_symlinks=False)


def _kind(info: os.stat_result) -> str:
    if (stat.S_ISLNK(info.st_mode) or
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        return "symlink"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    return "file" if stat.S_ISREG(info.st_mode) else "special"


def _key(stamp: Stamp) -> tuple[int, int]:
    return stamp.device, stamp.inode


def _reason(exc: Exception) -> str:
    if isinstance(exc, OSError):
        return errno.errorcode.get(exc.errno, "OS_ERROR")
    return str(exc)


def _names(path: Path, expected: Stamp) -> list[str]:
    # The synthetic final name is never opened. Walk every directory component.
    with _parent(path / "_") as parent:
        if parent is None:
            current = os.lstat(path)
            if _kind(current) != "directory" or _key(_stamp(current)) != _key(expected):
                raise _Skip("directory_replaced")
            return sorted(os.listdir(path))
        if _key(_stamp(os.fstat(parent))) != _key(expected):
            raise _Skip("directory_replaced")
        fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            return sorted(os.listdir(fd))
        finally:
            os.close(fd)


def _recheck(path: Path, first: Entry) -> Entry:
    """A stable replacement may enter under its new identity, never the old one."""
    assert first.stamp is not None
    try:
        info = _lookup(path)
        if _kind(info) != "file" or not info.st_ino:
            return Entry(first.path, "file", "changed", "lost_identity")
        current = _stamp(info)
        if current == first.stamp:
            return first
        if _key(current) != _key(first.stamp):
            again = _lookup(path)
            if _kind(again) == "file" and _stamp(again) == current:
                return Entry(first.path, "file", "changed", "replacement_rechecked", current)
            return Entry(first.path, "file", "changed", "unstable_replacement")
        return Entry(first.path, "file", "changed", "metadata_changed")
    except (OSError, _Skip) as exc:
        return Entry(first.path, "file", "error", _reason(exc))


def _consolidate(rows: dict[str, Entry],
                 conflicts: set[tuple[int, int]]) -> tuple[Identity, ...]:
    groups: dict[tuple[int, int], list[str]] = defaultdict(list)
    for name in sorted(rows):
        row = rows[name]
        if row.kind == "file" and row.stamp is not None:
            groups[_key(row.stamp)].append(name)
    result = []
    for names in groups.values():
        reference = rows[names[0]].stamp
        assert reference is not None
        if (_key(reference) in conflicts or
                any(rows[name].stamp != reference for name in names)):
            for name in names:
                rows[name] = Entry(name, "file", "changed", "conflicting_metadata")
        else:
            result.append(Identity(reference, tuple(names)))
    return tuple(result)


def discover(root: PathArg, *, exclude: Iterable[str] = (),
             exclude_ext: Iterable[str] = ()) -> Inventory:
    """Return one in-memory inventory. Exclusions match whole directory names."""
    if isinstance(exclude, str):
        raise ValueError("use a sequence of directory names")
    excluded = set(exclude)
    if any(not isinstance(n, str) or n in ("", ".", "..") or "/" in n or
           "\\" in n or "\x00" in n for n in excluded):
        raise ValueError("each exclusion must be one directory name")
    filters = tuple(sorted(excluded))
    extensions = tuple(exclude_ext)
    if any(not ext.startswith(".") or ext == "." or "/" in ext for ext in extensions):
        raise ValueError("use extensions starting with a dot")
    raw = os.fsdecode(root)
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        raise ValueError("use a non-empty root without parent traversal")
    base = Path(raw).absolute()

    def rejected(reason: str) -> Inventory:
        return Inventory(str(base), False, False, filters,
                         (Entry(".", "directory", "error", reason),), (), 0)

    try:
        info = _lookup(base)
        if _kind(info) != "directory" or not info.st_ino:
            return rejected("invalid_root")
        root_stamp = _stamp(info)
    except (OSError, _Skip) as exc:
        return rejected(_reason(exc))

    rows: dict[str, Entry] = {}
    pending = [(".", root_stamp)]
    visited = []
    while pending:
        rel, before = pending.pop()
        directory = base / rel
        try:
            names = _names(directory, before)
        except (OSError, _Skip) as exc:
            if rel == ".":
                return rejected(_reason(exc))
            rows[rel] = Entry(rel, "directory", "error", _reason(exc))
            continue
        visited.append((rel, before))
        for name in names:
            child = directory / name
            key = child.relative_to(base).as_posix()
            try:
                info = _lookup(child)
                kind = _kind(info)
                if kind in ("symlink", "special"):
                    rows[key] = Entry(key, kind, "skipped", "outside_scope")
                elif kind == "directory" and name in excluded:
                    rows[key] = Entry(key, kind, "excluded", "directory_filter")
                elif kind == "file" and name.endswith(extensions):
                    rows[key] = Entry(key, kind, "excluded", "extension_filter")
                elif not info.st_ino:
                    rows[key] = Entry(key, kind, "error", "unknown_identity")
                else:
                    stamp = _stamp(info)
                    rows[key] = Entry(key, kind, "ok", stamp=stamp)
                    if kind == "directory":
                        pending.append((key, stamp))
            except (OSError, _Skip) as exc:
                rows[key] = Entry(key, "unknown", "error", _reason(exc))

    # A late metadata change concerns the object even if the detecting path
    # loses its stamp. Retain the identity until all aliases have been checked.
    conflicts: set[tuple[int, int]] = set()
    for name, row in rows.items():
        if row.kind == "file" and row.stamp is not None:
            rows[name] = _recheck(base / name, row)
            if rows[name].reason == "metadata_changed":
                conflicts.add(_key(row.stamp))

    # Revisit from the root after collecting names. A moved directory cannot
    # lend its old associations to a replacement tree.
    lost: set[str] = set()
    root_ok = True
    for name, before in visited:
        try:
            now = _lookup(base / name)
            if _kind(now) != "directory" or _key(_stamp(now)) != _key(before):
                raise _Skip("directory_replaced")
            if _stamp(now) != before:
                rows[name] = Entry(name, "directory", "changed", "directory_metadata_changed")
        except (OSError, _Skip) as exc:
            if name == ".":
                root_ok = False
            lost.add(name)
            rows[name] = Entry(name, "directory", "error", _reason(exc))

    if lost:
        for name, row in rows.items():
            if row.stamp and any(p.as_posix() in lost for p in Path(name).parents):
                rows[name] = replace(row, stamp=None, status="changed", reason="lost_parent")

    identities = _consolidate(rows, conflicts)
    entries = tuple(rows[k] for k in sorted(rows))
    complete = root_ok and all(e.status in ("ok", "excluded", "skipped") for e in entries)
    return Inventory(str(base), root_ok, complete, filters, entries, identities,
                     sum(item.stamp.size for item in identities), root_stamp)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("root", metavar="ROOT")
    parser.add_argument("--exclude", action="append", default=[], metavar="NAME[,NAME]")
    args = parser.parse_args(argv)
    try:
        report = discover(args.root, exclude=[s for arg in args.exclude for s in arg.split(",")])
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(dict(version=__version__, **asdict(report))))
    return 0 if report.complete else 3


if __name__ == "__main__":
    sys.exit(main())
