"""Verify publication visibility after abrupt writer exits with real SQLite."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCANNER = Path(__file__).resolve().parents[1] / "scanner.py"
ORIGINAL = {"a": b"ABCD", "b": b"ABCD", "sub/c": b"ABCD",
            "d": b"WXYZ", "e": b"", "sub/f": b""}

# This code runs only in the disposable writer process. Do not let Python
# close connections or run cleanup handlers on behalf of the interrupted CLI.
WRITER = """
import os
import sys
from unittest.mock import patch

project, root, database, point = sys.argv[1:]
sys.path.insert(0, project)
import scanner
import scanstore

commit = scanstore._commit

def interrupt(connection):
    if not connection.in_transaction or not connection.total_changes:
        raise RuntimeError("expected an active publication with pending writes")
    if point == "before":
        os._exit(79)
    if point == "after":
        commit(connection)
        os._exit(80)
    raise ValueError(point)

with patch.object(scanstore, "_commit", interrupt):
    sys.exit(scanner.main(["scan", root, "--db", database]))
"""


class PublicationTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.work = Path(private.name).resolve(strict=True)
        self.root = self.work / "input tree"
        self.database = self.work / "state.sqlite"
        self.root.mkdir()
        (self.root / "sub").mkdir()
        for name, data in ORIGINAL.items():
            path = self.root / name
            self.assertTrue(path.resolve().is_relative_to(self.root))
            with path.open("xb") as stream:
                self.assertEqual(stream.write(data), len(data))

    def child(self, *args):
        env = dict(os.environ, TMPDIR=str(self.work), TEMP=str(self.work),
                   TMP=str(self.work), PYTHONUTF8="1")
        return subprocess.run(
            [sys.executable, "-B", *args], cwd=self.work, env=env,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
        )

    def interrupt(self, point):
        proc = self.child("-I", "-u", "-c", WRITER, SCANNER.parent,
                          self.root, self.database, point)
        self.assertEqual(proc.returncode, {"before": 79, "after": 80}[point], proc.stderr)
        self.assertFalse(proc.stdout.strip(), "writer sent a response before the cut")

    def query(self, command):
        return self.child(SCANNER, command, "--db", self.database, "--format", "json")

    def successful(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def check_publication(self, *, changed, filters=()):
        # Each reader starts after the writer is gone, with a new connection.
        report = self.successful(self.query("report"))
        duplicates = self.successful(self.query("duplicates"))
        expected = dict(ORIGINAL)
        if changed:
            expected["sub/c"] = b"1234"
        self.assertCountEqual(
            [(tuple(f["paths"]), f["sha256"]) for f in report["files"]],
            [((path,), hashlib.sha256(data).hexdigest()) for path, data in expected.items()],
        )
        self.assertCountEqual(report["filters"]["exclude"], filters)
        self.assertIsNotNone(report["run_id"])
        self.assertEqual(report["root"], str(self.root))
        self.assertIs(report["complete"], True)
        for field in ("root", "run_id", "totals", "complete"):
            self.assertEqual(duplicates[field], report[field], field)
        totals = report["totals"]
        self.assertEqual(totals["identities"], 6)
        self.assertEqual(totals["groups"], 2)
        self.assertEqual(totals["redundant_bytes"], 4 if changed else 8)
        copies = (("a",), ("b",)) if changed else (("a",), ("b",), ("sub/c",))
        for doc in (report, duplicates):
            groups = []
            for group in doc["groups"]:
                members = tuple(sorted(tuple(m["paths"]) for m in group["members"]))
                groups.append((members, group["size"], group["redundant_bytes"]))
            self.assertCountEqual(groups, [
                (copies, 4, 4 if changed else 8),
                ((("e",), ("sub/f",)), 0, 0),
            ])
        self.assertCountEqual(report["groups"], duplicates["groups"])
        return report["run_id"]

    def publish_then_change_input(self):
        scan = self.successful(self.child(SCANNER, "scan", self.root, "--db",
                                          self.database, "--exclude", "cache"))
        prior = self.check_publication(changed=False, filters=("cache",))
        self.assertEqual(scan["run_id"], prior)
        target = self.root / "sub/c"
        before = target.stat()
        target.write_bytes(b"1234")
        os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(target.stat().st_mtime_ns, before.st_mtime_ns)
        return prior

    def test_interrupted_first_publication_leaves_no_result(self):
        self.interrupt("before")
        for command in ("report", "duplicates"):
            proc = self.query(command)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn(b"no published scan", proc.stderr)
            self.assertNotIn(b"Traceback", proc.stderr)
            self.assertFalse(proc.stdout.strip())
        scan = self.successful(self.child(SCANNER, "scan", self.root, "--db", self.database))
        self.assertEqual(self.check_publication(changed=False), scan["run_id"])

    def test_before_commit_preserves_previous_run_and_allows_retry(self):
        prior = self.publish_then_change_input()
        self.interrupt("before")
        self.assertEqual(self.check_publication(changed=False, filters=("cache",)), prior)
        retry = self.successful(self.child(SCANNER, "scan", self.root, "--db", self.database))
        self.assertNotEqual(retry["run_id"], prior)
        self.assertEqual(self.check_publication(changed=True), retry["run_id"])

    def test_after_commit_lost_response_still_leaves_new_run_visible(self):
        prior = self.publish_then_change_input()
        self.interrupt("after")
        self.assertNotEqual(self.check_publication(changed=True), prior)
