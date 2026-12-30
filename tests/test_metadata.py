"""Re-scan real bytes when one file still presents its previous metadata."""

from collections import Counter
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import batchcompare
import fileinventory
import fileprobe
import scanengine
import scanstore


SCANNER = Path(__file__).resolve().parents[1] / "scanner.py"


class MetadataTests(unittest.TestCase):
    def measured_scan(self, root, data, previous=None):
        names = {}
        for name in data:
            info = (root / name).stat()
            names[info.st_dev, info.st_ino] = name
        self.assertEqual(len(names), 6)
        stamp = fileprobe._stamp
        observe = fileprobe.observe
        masked = Counter()
        hashes = []

        def metadata(module):
            def checked(info):
                current = stamp(info)
                if (current.device, current.inode) == (previous.device, previous.inode):
                    masked[module] += 1
                    return previous
                return current
            return checked

        def sha256():
            hashes.append(hashlib.sha256())
            return hashes[-1]

        def observed(path, **options):
            before = len(hashes)
            obs = observe(path, **options)
            self.assertEqual(len(hashes), before + 1)
            expected = hashlib.sha256(data[path.relative_to(root).as_posix()]).hexdigest()
            self.assertEqual((hashes[-1].hexdigest(), obs.digest), (expected, expected))
            return obs

        def trace(module, expected):
            sizes, eof = Counter(), Counter()

            def read(fd, count):
                self.assertTrue(0 < count <= 4)
                info = os.fstat(fd)
                name = names[info.st_dev, info.st_ino]
                self.assertFalse(eof[name])
                chunk = os.read(fd, count)
                sizes[name] += len(chunk)
                self.assertLessEqual(sizes[name], len(data[name]))
                if not chunk:
                    eof[name] += 1
                return chunk

            stack.enter_context(patch.object(module, "_read", read))
            opened = stack.enter_context(patch.object(module, "_opened", wraps=module._opened))
            return expected, sizes, eof, opened

        compared = set(data) - ({"d", "sub/c"} if previous else {"d"})
        with ExitStack() as stack:
            if previous:
                for module in (fileinventory, fileprobe, batchcompare):
                    stack.enter_context(patch.object(module, "_stamp", metadata(module)))
            stack.enter_context(patch.object(fileprobe, "hashlib", SimpleNamespace(sha256=sha256)))
            stack.enter_context(patch.object(fileprobe, "observe", observed))
            traces = [trace(fileprobe, set(data)), trace(batchcompare, compared)]
            result = scanengine.collect(root)

        self.assertEqual(len(hashes), 6)
        for expected, sizes, eof, opened in traces:
            self.assertCountEqual([c.args[0] for c in opened.call_args_list],
                                  [root / name for name in expected])
            self.assertEqual(sizes, Counter({name: len(data[name]) for name in expected}))
            self.assertEqual(eof, Counter(expected))
        if previous:
            # The new digest leaves sub/c alone, so comparison never opens it.
            self.assertEqual(set(masked), {fileinventory, fileprobe})
        return result

    def test_three_passes_with_previous_metadata_on_third(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work).resolve(strict=True)
            root, db = base / "input tree", base / "state.sqlite"
            (root / "sub").mkdir(parents=True)
            data = {"a": b"ABCD", "b": b"ABCD", "sub/c": b"ABCD", "d": b"WXYZ",
                    "e": b"", "sub/f": b""}
            for name, content in data.items():
                with (root / name).open("xb") as stream:
                    self.assertEqual(stream.write(content), len(content))
            target = root / "sub/c"
            old = fileprobe._stamp(target.stat())
            runs = set()
            for index in range(3):
                changed = index == 2
                if changed:
                    data["sub/c"] = b"1234"
                    target.write_bytes(data["sub/c"])
                    # Make the masking observable even with coarse timestamps.
                    os.utime(target, ns=(target.stat().st_atime_ns, old.mtime_ns - 10**10))
                    self.assertNotEqual(target.stat().st_mtime_ns, old.mtime_ns)
                result = self.measured_scan(root, data, old if changed else None)
                scanstore.publish(db, result)
                env = dict(os.environ, TMPDIR=work, TEMP=work, TMP=work, PYTHONUTF8="1")
                proc = subprocess.run(
                    [sys.executable, "-B", SCANNER, "report", "--db", db, "--format", "json"],
                    cwd=base, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                doc = json.loads(proc.stdout)
                self.assertEqual((doc["root"], doc["run_id"]), (str(root), result.run_id))
                self.assertTrue(doc["complete"])
                runs.add(doc["run_id"])
                totals = dict(paths=6, identities=6, hashes=6, hash_attempts=6, logical_bytes=16,
                              hash_bytes=16, comparison_bytes=8 if changed else 12, groups=2,
                              redundant_bytes=4 if changed else 8)
                for key, value in totals.items():
                    self.assertEqual(doc["totals"][key], value, key)
                self.assertCountEqual([(f["paths"], f["sha256"]) for f in doc["files"]],
                                      [([n], hashlib.sha256(b).hexdigest()) for n, b in data.items()])
                c, = [f for f in doc["files"] if f["paths"] == ["sub/c"]]
                for key, value in vars(old).items():
                    self.assertEqual(c[key], value, key)
                groups = [sorted(m["paths"][0] for m in g["members"]) for g in doc["groups"]]
                self.assertCountEqual(groups, [["a", "b"] if changed else ["a", "b", "sub/c"],
                                               ["e", "sub/f"]])
            self.assertEqual(len(runs), 3)


if __name__ == "__main__":
    unittest.main()
