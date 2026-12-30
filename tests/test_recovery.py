"""Exercise recovery with controlled changes on private, ordinary files."""
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import batchcompare
import scanengine
import scanstore


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve(strict=True)
        self.root = base / "data"
        self.root.mkdir()
        self.db = base / "inventory.sqlite3"
        for name in "abcd":
            (self.root / name).write_bytes(b"X" if name != "d" else b"LONG")

    @staticmethod
    def members(doc):
        return sorted(sorted(m["paths"][0] for m in g["members"]) for g in doc["groups"])

    def test_move_representative_to_singleton_after_first_batch(self):
        # A matched B. Before comparing C, change A to the contents of D.
        original = batchcompare._batch
        calls = 0

        def change(*args):
            nonlocal calls
            result = original(*args)
            calls += 1
            if calls == 1:
                (self.root / "a").write_bytes(b"LONG")
            return result

        with patch.object(batchcompare, "_batch", change):
            result = scanengine.collect(self.root, batch_size=1)
        scanstore.publish(self.db, result)
        doc = scanstore.read_published(self.db)
        self.assertTrue(doc["complete"])
        self.assertEqual(self.members(doc), [["a", "d"], ["b", "c"]])
        self.assertEqual(doc["totals"]["hash_attempts"], 5)
        self.assertEqual(doc["totals"]["redundant_bytes"], 5)
        self.assertNotIn(1, [row["ref"] for row in doc["files"]])
        self.assertTrue(any(i["ref"] == 1 for i in doc["issues"]))

    def test_candidate_loss_is_partial(self):
        first = scanengine.collect(self.root)
        scanstore.publish(self.db, first)
        compare = batchcompare.compare
        calls = 0

        def change(ref, others, **kwargs):
            nonlocal calls
            calls += 1
            self.assertLessEqual(calls, 2)
            # Make the candidate disappear before the comparison opens it.
            (self.root / "c").unlink()
            return compare(ref, others, **kwargs)

        with patch.object(batchcompare, "compare", change):
            second = scanengine.collect(self.root)
        scanstore.publish(self.db, second)
        doc = scanstore.read_published(self.db)
        self.assertEqual(doc["run_id"], second.run_id)
        self.assertFalse(doc["complete"])
        self.assertEqual(self.members(doc), [["a", "b"]])
        self.assertTrue(any(i["path"] == "c" and i["unresolved"] for i in doc["issues"]))

    def test_one_extra_observation_for_persistent_instability(self):
        compare = batchcompare.compare
        changes = []

        # Keep identical content so that the recovered version returns to this key.
        def invalidate(ref, others, **kwargs):
            for path, stamp in zip((ref, *others), kwargs["expected"], strict=True):
                if Path(path).name == "a":
                    self.assertLess(len(changes), 2)
                    os.utime(path, ns=(stamp.mtime_ns, stamp.mtime_ns + 4_000_000_000))
                    self.assertNotEqual(path.stat().st_mtime_ns, stamp.mtime_ns)
                    changes.append(path)
            return compare(ref, others, **kwargs)

        with patch.object(batchcompare, "compare", invalidate):
            result = scanengine.collect(self.root)
        self.assertEqual(changes, [self.root / "a"] * 2)
        self.assertEqual(result.hash_attempts, 5)
        self.assertFalse(result.summary()["complete"])
        self.assertTrue(any(i["reason"] == "observation_limit" for i in result.issues))
        self.assertEqual([f.paths[0] for f in result.files], ["b", "c", "d"])
        scanstore.publish(self.db, result)
        self.assertEqual(self.members(scanstore.read_published(self.db)), [["b", "c"]])

    def test_publish_between_summary_and_detail(self):
        first = scanengine.collect(self.root)
        scanstore.publish(self.db, first)
        (self.root / "c").write_bytes(b"Z")
        second = scanengine.collect(self.root)
        details = scanstore._details

        def interleave(con, run_id):
            if run_id == first.run_id:
                scanstore.publish(self.db, second)
            return details(con, run_id)

        with patch.object(scanstore, "_details", interleave):
            before = scanstore.read_published(self.db)
        after = scanstore.read_published(self.db)
        self.assertEqual((before["run_id"], after["run_id"]), (first.run_id, second.run_id))
        self.assertEqual(self.members(before), [["a", "b", "c"]])
        self.assertEqual(self.members(after), [["a", "b"]])

    def test_rollback_on_write_error(self):
        first = scanengine.collect(self.root)
        scanstore.publish(self.db, first)
        with patch.object(scanstore, "_insert_members", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):
                scanstore.publish(self.db, scanengine.collect(self.root))
        self.assertEqual(scanstore.read_published(self.db)["run_id"], first.run_id)

    def test_foreign_db_is_untouched(self):
        con = sqlite3.connect(self.db)
        try:
            con.execute("CREATE TABLE unrelated(n)")
        finally:
            con.close()
        before = self.db.read_bytes()
        with self.assertRaises(ValueError):
            scanstore.publish(self.db, scanengine.collect(self.root))
        self.assertEqual(self.db.read_bytes(), before)
