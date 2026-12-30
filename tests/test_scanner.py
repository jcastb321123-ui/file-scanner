"""Integration tests for the scanner CLI using private, synthetic data."""

from collections import defaultdict
from copy import deepcopy
import errno
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCANNER = Path(__file__).resolve().parents[1] / "scanner.py"
SAMPLE = {"a": b"ABCD", "b": b"ABCD", "sub/c": b"ABCD", "d": b"WXYZ",
          "e": b"", "sub/f": b""}


def expected(data, comparison_bytes, aliases=None):
    """Derive membership from the fixture bytes, independent of stored hashes."""
    aliases = aliases or {}
    copies = defaultdict(list)
    files = []
    for name, content in data.items():
        names = tuple(sorted((name, *aliases.get(name, ()))))
        copies[content].append(names)
        files.append((names, len(content), hashlib.sha256(content).hexdigest()))
    groups = [(tuple(sorted(members)), len(content), (len(members) - 1) * len(content))
              for content, members in copies.items() if len(members) >= 2]
    size = sum(map(len, data.values()))
    totals = dict(paths=sum(len(row[0]) for row in files), identities=len(files),
                  logical_bytes=size, hashes=len(files), hash_attempts=len(files), hash_bytes=size,
                  comparison_bytes=comparison_bytes, groups=len(groups),
                  redundant_bytes=sum(row[2] for row in groups))
    return totals, files, groups


def snapshot(root):
    """Include excluded files and directories, ignoring read access timestamps."""
    result = {}
    for path in root.rglob("*"):
        info = path.lstat()
        content = path.read_bytes() if path.is_file() else None
        result[path.relative_to(root).as_posix()] = (
            info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, content)
    return result


class ScannerTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.work = Path(private.name).resolve(strict=True)
        self.root = self.work / "first tree"
        self.root.mkdir()
        self.db = self.work / "state.sqlite"

    def populate(self, root, data):
        self.assertEqual(root.resolve().parent, self.work)
        for name, content in data.items():
            path = root / name
            self.assertTrue(path.resolve().is_relative_to(root))
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                self.assertEqual(stream.write(content), len(content))

    def cli(self, *args, exit_code=0):
        env = dict(os.environ, TMPDIR=str(self.work), TEMP=str(self.work),
                   TMP=str(self.work), PYTHONUTF8="1")
        proc = subprocess.run([sys.executable, "-B", SCANNER, *args], cwd=self.work,
                              env=env, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=15)
        self.assertEqual(proc.returncode, exit_code, proc.stderr)
        if exit_code:
            self.assertTrue(proc.stderr.strip())
            self.assertFalse(proc.stdout.strip())
            return proc.stderr.decode("utf-8")
        return json.loads(proc.stdout)

    def scan(self, root, *options):
        before = snapshot(root)
        result = self.cli("scan", root, "--db", self.db, *options)
        self.assertEqual(snapshot(root), before)
        self.assertEqual(result["root"], str(root))
        self.assertIsNotNone(result["run_id"])
        self.assertIs(result["complete"], True)
        return result

    def query(self, command, root=None, exit_code=0):
        selector = () if root is None else ("--root", root)
        return self.cli(command, "--db", self.db, "--format", "json", *selector,
                        exit_code=exit_code)

    def check_groups(self, rows, wanted):
        found = {}
        for group in rows:
            self.assertIsNotNone(group["id"])
            self.assertNotIn(group["id"], found)
            members = tuple(sorted(tuple(sorted(m["paths"])) for m in group["members"]))
            found[group["id"]] = (members, group["size"], group["redundant_bytes"])
        self.assertCountEqual(found.values(), wanted)
        return found

    def published(self, scan, data, comparison_bytes, *, aliases=None, selector=None):
        totals, files, groups = expected(data, comparison_bytes, aliases)
        for key, value in totals.items():
            self.assertEqual(scan["totals"][key], value, key)
        report = self.query("report", selector)
        duplicates = self.query("duplicates", selector)
        for doc in (report, duplicates):
            for key in ("root", "run_id", "complete", "totals"):
                self.assertEqual(doc[key], scan[key], key)
        self.assertEqual(self.check_groups(report["groups"], groups),
                         self.check_groups(duplicates["groups"], groups))
        actual = [(tuple(sorted(f["paths"])), f["size"], f["sha256"])
                  for f in report["files"]]
        self.assertCountEqual(actual, files)
        return report

    def change_c(self):
        path = self.root / "sub/c"
        before = path.stat()
        path.write_bytes(b"1234")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(path.stat().st_size, before.st_size)
        self.assertEqual(path.stat().st_mtime_ns, before.st_mtime_ns)
        return {**SAMPLE, "sub/c": b"1234"}

    def test_three_passes_with_same_size_and_restored_mtime(self):
        self.populate(self.root, SAMPLE)
        runs = []
        for index in range(3):
            data = self.change_c() if index == 2 else SAMPLE
            scan = self.scan(self.root)
            runs.append(scan["run_id"])
            self.published(scan, data, 8 if index == 2 else 12)
        self.assertEqual(len(set(runs)), 3)

    def test_membership_oracle_rejects_wrong_member_with_unchanged_totals(self):
        self.populate(self.root, SAMPLE)
        report = self.published(self.scan(self.root), SAMPLE, 12)
        defective = deepcopy(report)
        member, = [m for g in defective["groups"] for m in g["members"]
                   if m["paths"] == ["sub/c"]]
        member["paths"] = ["d"]
        self.assertEqual(defective["totals"], report["totals"])
        with self.assertRaises(AssertionError):
            self.check_groups(defective["groups"], expected(SAMPLE, 12)[2])

    def test_hard_link_adds_one_path_without_another_member_or_hash(self):
        self.populate(self.root, SAMPLE)
        data = self.change_c()
        alias = self.root / "alias a"
        try:
            os.link(self.root / "a", alias)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM, errno.ENOTSUP, errno.ENOSYS):
                self.skipTest(f"hard links unavailable ({exc.errno})")
            raise
        self.assertTrue(alias.samefile(self.root / "a"))
        self.published(self.scan(self.root), data, 8, aliases={"a": ("alias a",)})

    def test_filters_and_publication_survive_loss_of_originals(self):
        data = {**SAMPLE, "cached/keep": b"x"}
        self.populate(self.root, {**data, "cache/drop": b"ABCD", "sub/tmp/drop": b""})
        scan = self.scan(self.root, "--exclude", "cache,tmp")
        before = snapshot(self.root)
        offline = self.work / "offline"
        self.root.rename(offline)
        self.cli("scan", self.root, "--db", self.db, exit_code=1)
        report = self.published(scan, data, 12, selector=self.root)
        self.assertCountEqual(report["filters"]["exclude"], ["cache", "tmp"])
        self.assertFalse(self.root.exists())
        self.assertEqual(snapshot(offline), before)

    def test_multiple_roots_require_exact_selection(self):
        second = self.work / "second tree"
        second.mkdir()
        first_data = {"a": b"x", "b": b"x"}
        second_data = {"a": b"y", "b": b"z"}
        self.populate(self.root, first_data)
        self.populate(second, second_data)
        first_scan = self.scan(self.root)
        self.query("report", second, exit_code=2)
        second_scan = self.scan(second)
        for command in ("report", "duplicates"):
            diagnostic = self.query(command, exit_code=2)
            for path in (self.root, second):
                self.assertIn(path.name, diagnostic)
        self.published(first_scan, first_data, 2, selector=self.root)
        self.published(second_scan, second_data, 0, selector=second)

    def test_missing_root_is_not_published_as_empty(self):
        missing = self.work / "absent"
        self.cli("scan", missing, "--db", self.db, exit_code=1)
        self.assertFalse(missing.exists())
        self.published(self.scan(self.root), {}, 0)
        self.query("duplicates", missing, exit_code=2)

    def test_database_inside_input_is_rejected_without_writing(self):
        self.populate(self.root, SAMPLE)
        before = snapshot(self.root)
        self.cli("scan", self.root, "--db", self.root / "sub/state.db", exit_code=2)
        self.assertEqual(snapshot(self.root), before)


if __name__ == "__main__":
    unittest.main()
