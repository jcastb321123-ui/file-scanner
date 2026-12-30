"""Publish one complete, self-contained result per root, using SQLite."""
from contextlib import closing
from dataclasses import asdict
import json
import os
from pathlib import Path
import sqlite3
import stat

from scanengine import Result

_APPLICATION_ID = 0x4653434E
_SCHEMA = (
    """CREATE TABLE runs (
        root BLOB PRIMARY KEY NOT NULL, run_id TEXT UNIQUE NOT NULL,
        header TEXT NOT NULL, entries TEXT NOT NULL)""",
    """CREATE TABLE files (
        run_id TEXT REFERENCES runs(run_id) ON DELETE CASCADE NOT NULL,
        ref INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY(run_id,ref))""",
    """CREATE TABLE members (
        run_id TEXT NOT NULL, group_id INTEGER NOT NULL, ref INTEGER NOT NULL,
        PRIMARY KEY(run_id,ref),
        FOREIGN KEY(run_id,ref) REFERENCES files(run_id,ref) ON DELETE CASCADE)""",
)


def storage_path(db: Path, root: Path | None = None) -> Path:
    """Require a private local state directory, separate from the input tree."""
    if not db.name or db.name in ("..", ".") or (os.name == "nt" and ":" in db.name):
        raise ValueError("invalid database filename")
    base = db.absolute()
    parent = base.parent.resolve(strict=True)
    target = parent / base.name
    if root is not None:
        tree = root.absolute()
        if base.is_relative_to(tree) or target.is_relative_to(tree):
            raise ValueError("put the database outside the input tree")
    has_database = False
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            info = os.lstat(str(target) + suffix)
        except FileNotFoundError:
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError("unsafe database or journal path")
        if not suffix:
            has_database = True
        elif not has_database:
            raise ValueError("orphaned journal or database name conflict")
    return target


def _check_database(connection, *, create=False):
    app = connection.execute("PRAGMA application_id").fetchone()[0]
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    if (app, version) == (_APPLICATION_ID, 1):
        return
    if app or version or connection.execute("SELECT 1 FROM sqlite_master").fetchone():
        raise ValueError("foreign or unsupported database")
    if not create:
        raise ValueError("no published scan")
    connection.execute("BEGIN IMMEDIATE")
    for statement in _SCHEMA:
        connection.execute(statement)
    connection.execute(f"PRAGMA application_id={_APPLICATION_ID}")
    connection.execute("PRAGMA user_version=1")
    connection.commit()


def _prepare(result: Result):
    files = {}
    names, physical, used = set(), set(), set()
    for f in result.files:
        key = (f.stamp.device, f.stamp.inode)
        if (not f.paths or f.ref in files or key in physical or not key[1]
                or len(set(f.paths)) != len(f.paths) or names.intersection(f.paths)):
            raise RuntimeError("inconsistent observation inventory")
        physical.add(key)
        names.update(f.paths)
        files[f.ref] = f
    members = []
    for group_id, group in enumerate(result.groups, 1):
        if (len(group) < 2 or any(ref not in files for ref in group)
                or len({files[ref].key for ref in group}) != 1
                or len(set(group)) != len(group) or used.intersection(group)):
            raise RuntimeError("invalid membership")
        used.update(group)
        members.extend((group_id, ref) for ref in group)
    observations = [(ref, json.dumps(dict(ref=ref, **asdict(f.stamp), paths=f.paths,
                                          access_path=f.paths[0], status="ok",
                                          sha256=f.sha256, observed_ns=f.observed_ns)))
                    for ref, f in sorted(files.items())]
    return observations, sorted(members)


def _insert_members(connection, run_id, members):
    connection.executemany("INSERT INTO members VALUES(?,?,?)",
                           ((run_id, group, ref) for group, ref in members))


def _details(connection, run_id):
    files = connection.execute("SELECT ref,data FROM files WHERE run_id=? ORDER BY ref",
                               (run_id,)).fetchall()
    members = connection.execute(
        "SELECT group_id,ref FROM members WHERE run_id=? ORDER BY group_id,ref",
        (run_id,)).fetchall()
    return files, members


def _commit(connection):
    connection.commit()


def publish(db: Path, result: Result) -> None:
    db = storage_path(db, Path(result.root))
    # Also reject aliases such as a second mount of the root directory.
    tree = os.lstat(result.root)
    if not stat.S_ISDIR(tree.st_mode):
        raise RuntimeError("root unavailable before publication")
    if any(os.path.samestat(tree, parent.stat()) for parent in db.parents):
        raise ValueError("put the database outside the input tree")
    files, members = _prepare(result)
    root, run = os.fsencode(result.root), result.run_id
    header = (run, json.dumps(result.summary()), json.dumps(result.entries))
    with closing(sqlite3.connect(db, isolation_level=None)) as con:
        con.execute("PRAGMA foreign_keys=ON")
        _check_database(con, create=True)
        if con.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
            raise RuntimeError("a local WAL-capable database is required")
        con.execute("PRAGMA synchronous=FULL")
        con.execute("BEGIN IMMEDIATE")
        try:
            con.execute("DELETE FROM runs WHERE root=?", (root,))
            con.execute("INSERT INTO runs VALUES(?,?,?,?)", (root, *header))
            con.executemany("INSERT INTO files VALUES(?,?,?)",
                            ((run, ref, data) for ref, data in files))
            _insert_members(con, run, tuple(members))
            saved = con.execute("SELECT run_id,header,entries FROM runs WHERE root=?",
                                (root,)).fetchone()
            if saved != header or _details(con, run) != (files, members):
                raise RuntimeError("stored data differ from prepared publication")
            try:
                _commit(con)
            except sqlite3.Error as exc:
                if con.in_transaction:
                    raise
                # A lost acknowledgement must not cause another publication.
                try:
                    visible = read_published(db, result.root)["run_id"]
                except (sqlite3.Error, OSError, ValueError, RuntimeError):
                    visible = None
                if visible != run:
                    raise RuntimeError(f"publication uncertain for run {run}") from exc
        except BaseException:
            if con.in_transaction:
                con.rollback()
            raise


def read_published(db: Path, root: str | None = None, *, duplicates=False) -> dict:
    db = storage_path(db)
    if not db.exists():
        raise ValueError("no published scan")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True,
                                 isolation_level=None)) as con:
        con.execute("BEGIN")
        try:
            _check_database(con)
            options = [os.fsdecode(row[0]) for row in
                       con.execute("SELECT root FROM runs ORDER BY root")]
            if not options:
                raise ValueError("no published scan")
            if root is None and len(options) == 1:
                root = options[0]
            if root not in options:
                raise ValueError("select --root from " + json.dumps(options))
            run, header, entries = con.execute(
                "SELECT run_id,header,entries FROM runs WHERE root=?",
                (os.fsencode(root),)).fetchone()
            rows, members = _details(con, run)
        finally:
            con.rollback()
    report = json.loads(header)
    if (report["root"], report["run_id"]) != (root, run):
        raise RuntimeError("inconsistent scan header")
    files = {ref: json.loads(data) for ref, data in rows}
    groups = {}
    for group, ref in members:
        if ref not in files:
            raise RuntimeError("missing observation")
        groups.setdefault(group, []).append(files[ref])
    report["groups"] = [
        dict(id=group, size=items[0]["size"], members=items,
             redundant_bytes=(len(items) - 1) * items[0]["size"])
        for group, items in groups.items()]
    if not duplicates:
        report.update(files=list(files.values()), entries=json.loads(entries))
    return report
