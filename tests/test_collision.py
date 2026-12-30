"""Verify exact grouping and publication under a simulated shared candidate key."""

from collections import defaultdict
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import fileprobe
import scanengine
import scanstore


SCANNER = Path(__file__).resolve().parents[1] / "scanner.py"
SHARED = "0" * 64
DATA = {"p": b"ABCD", "q": b"ABCD", "r": b"WXYZ", "s": b"WXYZ"}
PAIRS = [("p", "q"), ("r", "s")]


class CollisionTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.work = Path(private.name).resolve(strict=True)
        self.root = self.work / "input tree"
        self.root.mkdir()
        self.db = self.work / "state.sqlite"

    def populate(self, names):
        for name in names:
            path = self.root / name
            self.assertEqual(path.resolve().parent, self.root)
            with path.open("xb") as stream:
                self.assertEqual(stream.write(DATA[name]), 4)

    def collect_shared(self, names, expected):
        original = fileprobe.observe
        seen = []

        def shared(path, **options):
            observation = original(path, **options)
            name = Path(path).relative_to(self.root).as_posix()
            self.assertEqual(observation.status, "ok")
            self.assertEqual(observation.bytes_read, 4)
            self.assertEqual(observation.digest, hashlib.sha256(DATA[name]).hexdigest())
            seen.append(name)
            return replace(observation, digest=SHARED)

        with patch.object(fileprobe, "observe", shared):
            result = scanengine.collect(self.root)
        self.assertCountEqual(seen, names)
        self.assertEqual(len(result.files), len(names))
        paths = {f.ref: f.paths[0] for f in result.files}
        self.assertCountEqual(paths.values(), names)
        for f in result.files:
            self.assertEqual(f.paths, (paths[f.ref],))
            self.assertEqual((f.stamp.size, f.sha256), (4, SHARED))
        self.assertCountEqual([tuple(sorted(paths[r] for r in group))
                               for group in result.groups], expected)
        self.assertGreater(result.comparison_bytes, 0)
        return result

    def query(self, command):
        env = dict(os.environ, TMPDIR=str(self.work), TEMP=str(self.work),
                   TMP=str(self.work), PYTHONUTF8="1")
        proc = subprocess.run(
            [sys.executable, "-B", SCANNER, command, "--db", self.db, "--format", "json"],
            cwd=self.work, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def check_readers(self, result, names, expected):
        report = self.query("report")
        duplicates = self.query("duplicates")
        indexed = {f["ref"]: f for f in report["files"]}
        self.assertEqual(len(indexed), len(report["files"]))
        self.assertCountEqual([tuple(f["paths"]) for f in indexed.values()],
                              [(name,) for name in names])
        for f in result.files:
            stored = indexed[f.ref]
            self.assertEqual(stored["paths"], list(f.paths))
            self.assertEqual(stored["sha256"], f.sha256)
            self.assertEqual(stored["size"], 4)
        for doc in (report, duplicates):
            self.assertEqual(doc["root"], str(self.root))
            self.assertEqual(doc["run_id"], result.run_id)
            self.assertIs(doc["complete"], True)
            for key, value in dict(paths=len(names), identities=len(names), hashes=len(names),
                                   logical_bytes=4 * len(names), hash_bytes=4 * len(names),
                                   groups=len(expected), redundant_bytes=4 * len(expected)).items():
                self.assertEqual(doc["totals"][key], value, key)
            groups = {}
            for group in doc["groups"]:
                self.assertNotIn(group["id"], groups)
                self.assertEqual((group["size"], group["redundant_bytes"]), (4, 4))
                members = []
                for member in group["members"]:
                    self.assertEqual(member, indexed[member["ref"]])
                    members.append(member["paths"][0])
                groups[group["id"]] = tuple(sorted(members))
            self.assertCountEqual(groups.values(), expected)
        self.assertEqual(report["totals"], duplicates["totals"])
        self.assertCountEqual(report["groups"], duplicates["groups"])
        return report, duplicates

    def test_equal_size_pairs_with_one_key_form_two_exact_groups(self):
        self.populate(DATA)
        result = self.collect_shared(DATA, PAIRS)
        scanstore.publish(self.db, result)
        self.check_readers(result, DATA, PAIRS)

    def test_singletons_with_one_key_are_not_duplicates(self):
        names = ("p", "r")
        self.populate(names)
        result = self.collect_shared(names, [])
        scanstore.publish(self.db, result)
        self.check_readers(result, names, [])

    def test_swapped_members_abort_publication_and_preserve_prior_run(self):
        self.populate(DATA)
        prior = scanengine.collect(self.root)
        scanstore.publish(self.db, prior)
        previous = self.check_readers(prior, DATA, PAIRS)
        result = self.collect_shared(DATA, PAIRS)
        self.assertNotEqual(prior.run_id, result.run_id)
        paths = {f.ref: f.paths[0] for f in result.files}
        refs = {path: ref for ref, path in paths.items()}
        swap = {refs["q"]: refs["r"], refs["r"]: refs["q"]}
        original = scanstore._insert_members
        injected = []

        def corrupt(connection, run_id, members):
            self.assertEqual(run_id, result.run_id)
            self.assertTrue(connection.in_transaction)
            altered = [(group, swap.get(ref, ref)) for group, ref in members]
            original(connection, run_id, altered)
            rows = connection.execute(
                "SELECT group_id, ref FROM members WHERE run_id=?", (run_id,)
            ).fetchall()
            self.assertCountEqual(rows, altered)
            groups = defaultdict(list)
            for group, ref in rows:
                groups[group].append(paths[ref])
            self.assertCountEqual([tuple(sorted(g)) for g in groups.values()],
                                  [("p", "r"), ("q", "s")])
            injected.append(run_id)

        with patch.object(scanstore, "_insert_members", corrupt):
            with self.assertRaisesRegex(RuntimeError, "stored data differ"):
                scanstore.publish(self.db, result)
        self.assertEqual(injected, [result.run_id])
        self.assertEqual(self.check_readers(prior, DATA, PAIRS), previous)


if __name__ == "__main__":
    unittest.main()
