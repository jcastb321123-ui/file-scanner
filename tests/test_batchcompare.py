"""Batch comparison contract tests. All inputs are private synthetic files."""

from collections import Counter
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import batchcompare
import fileprobe


DATA = b"\x00\r\n\x1a" + bytes(range(12))
SAME, OTHER, UNKNOWN = "EQUAL", "DIFFERENT", "UNVERIFIABLE"


def identity(info):
    return info.st_dev, info.st_ino


def stamp(path):
    info = path.stat()
    change = info.st_ctime_ns if sys.platform.startswith("linux") else None
    return fileprobe.Stamp(*identity(info), info.st_size, info.st_mtime_ns, change)


class BatchCompareTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.rep = self.make("reference.bin")

    def make(self, name, data=DATA):
        self.assertLessEqual(len(data), 4096)
        path = self.root / name
        self.assertEqual(path.resolve().parent, self.root)
        path.write_bytes(data)
        return path

    def check_results(self, report, paths, statuses, valid=True):
        self.assertIs(report.representative_valid, valid)
        self.assertIs(report.complete, valid and UNKNOWN not in statuses)
        self.assertIsInstance(report.results, tuple)
        self.assertEqual([r.path for r in report.results], [os.fspath(p) for p in paths])
        self.assertEqual([r.status for r in report.results], statuses)
        for result in report.results:
            if result.status == UNKNOWN:
                self.assertTrue(result.reason)

    def measured(self, paths, read=None, batch_size=8):
        """Track actual bytes, including EOF probes. Bound faulty read loops."""
        totals = Counter()
        descriptors = set()
        calls = 0

        def controlled(fd, count):
            nonlocal calls
            calls += 1
            self.assertLessEqual(calls, 256)
            self.assertTrue(0 < count <= 4)
            descriptors.add(fd)
            key = identity(os.fstat(fd))
            chunk = os.read(fd, count) if read is None else read(fd, count, key, totals[key])
            self.assertLessEqual(len(chunk), count)
            totals[key] += len(chunk)
            return chunk

        with patch.object(batchcompare, "_read", controlled):
            report = batchcompare.compare(self.rep, paths, block_size=4, batch_size=batch_size)
        self.assertTrue(descriptors)
        self.check_closed(descriptors)
        self.assertEqual(report.bytes_read, sum(totals.values()))
        self.assertEqual(report.block_size, 4)
        return report, totals

    def check_closed(self, descriptors):
        for fd in descriptors:
            with self.assertRaises(OSError) as closed:
                os.fstat(fd)
            self.assertEqual(closed.exception.errno, errno.EBADF)

    def test_empty_and_block_boundaries(self):
        for size in (0, 1, 3, 4, 5, 7, 8, 9, 4095, 4096):
            with self.subTest(size=size):
                data = (DATA * 256)[:size]
                self.rep.write_bytes(data)
                copy = self.make("copy", data)
                other = self.make("other", data[:-1] + b"!" if data else b"!")
                report = batchcompare.compare(self.rep, [copy, other], block_size=4)
                self.check_results(report, [copy, other], [SAME, OTHER])
                self.assertEqual(self.rep.read_bytes(), data)
                self.assertEqual(copy.read_bytes(), data)

    def test_same_size_candidates_and_distinct_sizes_keep_input_order(self):
        # A simulated collision supplies different contents under one candidate key.
        self.make("raw name", DATA[:-1] + b"!")
        raw = os.fspath(self.root) + os.sep + "." + os.sep + "raw name"
        paths = [raw, self.make("equal"), self.make("short", DATA[:-1]),
                 self.make("first", b"!" + DATA[1:]), self.make("long", DATA + b"!")]
        report = batchcompare.compare(self.rep, paths, block_size=4)
        self.check_results(report, paths, [OTHER, SAME, OTHER, OTHER, OTHER])

    def test_shared_reads_at_batch_boundaries(self):
        copies = [self.make(f"copy-{i}") for i in range(9)]
        for count, width, batches in ((7, 8, 1), (8, 8, 1), (9, 8, 2), (9, 1, 9)):
            with self.subTest(count=count, width=width):
                paths = copies[:count]
                report, totals = self.measured(paths, batch_size=width)
                self.check_results(report, paths, [SAME] * count)
                self.assertEqual(report.batches, batches)
                self.assertEqual(report.bytes_read, (count + batches) * len(DATA))
                self.assertEqual(totals[identity(self.rep.stat())], batches * len(DATA))
                for path in paths:
                    self.assertEqual(totals[identity(path.stat())], len(DATA))

    def test_short_reads_complete_each_block(self):
        paths = [self.make("equal"), self.make("last", DATA[:-1] + b"!")]
        shortened = set()

        def short(fd, count, key, consumed):
            if count > 1:
                shortened.add(key)
            return os.read(fd, 1)

        report, _ = self.measured(paths, short)
        self.check_results(report, paths, [SAME, OTHER])
        self.assertEqual(shortened, {identity(p.stat()) for p in [self.rep, *paths]})
        self.assertEqual(report.bytes_read, 3 * len(DATA))

    def test_open_limit_reduces_batch_and_releases_partial_attempt(self):
        self.check_capacity(persistent=False)

    def test_open_limit_on_one_candidate_does_not_block_its_neighbor(self):
        self.check_capacity(persistent=True)

    def check_capacity(self, persistent):
        paths = [self.make("first"), self.make("second")]
        blocked = str(paths[0] if persistent else paths[1])
        original = batchcompare._open
        live, attempts, faults = set(), [], []

        def limited(stack, name, expected, guard):
            self.assertLess(len(attempts), 7, "unexpected retry")
            if name == str(self.rep):
                # Check before a new open can reuse any previous descriptor.
                self.check_closed(live)
                live.clear()
            attempts.append(name)
            if name == blocked and (persistent or not faults):
                faults.append(len(live))
                raise OSError(errno.EMFILE, "simulated descriptor shortage")
            source = original(stack, name, expected, guard)
            live.add(source.fd)
            return source

        with patch.object(batchcompare, "_open", limited):
            report, totals = self.measured(paths, batch_size=2)
        self.check_closed(live)
        self.assertEqual(faults, [1, 1] if persistent else [2])
        self.assertEqual(attempts.count(str(self.rep)), 3)
        self.assertEqual(report.batches, 2)
        self.check_results(report, paths, [UNKNOWN if persistent else SAME, SAME])
        self.assertEqual(report.bytes_read, (2 if persistent else 4) * len(DATA))
        self.assertEqual(totals[identity(paths[0].stat())], 0 if persistent else len(DATA))
        self.assertEqual(totals[identity(paths[1].stat())], len(DATA))

    def test_candidate_fault_is_isolated_and_retry_works(self):
        bad = self.make("candidate")
        key = identity(bad.stat())
        paths = [self.make("same"), bad, self.make("other", b"!" + DATA[1:])]
        for fault in ("error", "early_eof", "extra"):
            with self.subTest(fault=fault):
                events = []
                trigger = len(DATA) if fault == "extra" else 4

                def inject(fd, count, current, consumed):
                    if current != key or consumed != trigger:
                        return os.read(fd, count)
                    events.append(fault)
                    if fault == "error":
                        raise OSError(errno.EIO, "candidate read failure")
                    if fault == "early_eof":
                        return b""
                    self.assertEqual(count, 1)
                    self.assertEqual(os.read(fd, 1), b"")
                    return b"!"

                report, totals = self.measured(paths, inject)
                self.assertEqual(events, [fault])
                self.assertEqual(totals[key], trigger + int(fault == "extra"))
                self.check_results(report, paths, [SAME, UNKNOWN, OTHER])
                retry = batchcompare.compare(self.rep, paths, block_size=4)
                self.check_results(retry, paths, [SAME, SAME, OTHER])

    def append_one(self, path, fd):
        self.assertEqual(path.resolve().parent, self.root)
        self.assertTrue(os.path.samestat(path.stat(), os.fstat(fd)))
        self.assertEqual(os.fstat(fd).st_size, len(DATA))
        with path.open("ab") as stream:
            self.assertEqual(stream.write(b"!"), 1)
        self.assertEqual(os.fstat(fd).st_size, len(DATA) + 1)
        self.assertEqual(path.stat().st_size, len(DATA) + 1)

    def test_changed_candidate_cannot_be_discarded_on_an_early_difference(self):
        bad = self.make("different", b"!" + DATA[1:])
        paths = [bad, self.make("stable")]
        key = identity(bad.stat())
        events = []

        def grow(fd, count, current, consumed):
            chunk = os.read(fd, count)
            if current == key and consumed == 0:
                self.assertNotEqual(chunk[0], DATA[0])
                self.append_one(bad, fd)
                events.append(len(chunk))
            return chunk

        report, _ = self.measured(paths, grow)
        self.assertEqual(events, [4])
        self.check_results(report, paths, [UNKNOWN, SAME])
        self.check_results(batchcompare.compare(self.rep, paths), paths, [OTHER, SAME])

    def test_representative_failure_on_second_batch_revokes_prior_decisions(self):
        for fault in ("error", "growth"):
            with self.subTest(fault=fault):
                self.check_second_batch_fault(fault)

    def check_second_batch_fault(self, fault):
        paths = [self.make("same"), self.make("different", b"!" + DATA[1:]),
                 self.make("next")]
        control = batchcompare.compare(self.rep, paths, block_size=4, batch_size=2)
        self.check_results(control, paths, [SAME, OTHER, SAME])
        rep = identity(self.rep.stat())
        first = {identity(p.stat()) for p in paths[:2]}
        reached = set()
        failures = []

        def fail_second_read(fd, count, key, consumed):
            if key in first:
                reached.add(key)
            if key == rep and consumed == len(DATA) and os.lseek(fd, 0, os.SEEK_CUR) == 0:
                self.assertEqual(reached, first)
                failures.append(consumed)
                if fault == "error":
                    raise OSError(errno.EIO, "second batch representative failure")
                chunk = os.read(fd, count)
                self.assertEqual(chunk, DATA[:4])
                self.append_one(self.rep, fd)
                return chunk
            return os.read(fd, count)

        report, _ = self.measured(paths, fail_second_read, batch_size=2)
        self.assertEqual(failures, [len(DATA)])
        self.check_results(report, paths, [UNKNOWN] * 3, valid=False)
        self.assertEqual(self.rep.read_bytes(), DATA + (b"!" if fault == "growth" else b""))

    def test_initial_stamps_and_stale_representative(self):
        paths = [self.make("a"), self.make("b")]
        baseline = [stamp(p) for p in [self.rep, *paths]]
        report = batchcompare.compare(self.rep, paths, expected=baseline)
        self.check_results(report, paths, [SAME, SAME])
        stale = baseline.copy()
        stale[1] = replace(stale[1], mtime_ns=stale[1].mtime_ns + 1)
        report = batchcompare.compare(self.rep, paths, expected=stale)
        self.check_results(report, paths, [UNKNOWN, SAME])
        self.rep.write_bytes(DATA[:-1])
        report = batchcompare.compare(self.rep, paths, expected=baseline)
        self.check_results(report, paths, [UNKNOWN, UNKNOWN], valid=False)

    def test_same_representative_path_and_missing_candidate(self):
        paths = [self.rep, self.root / "absent", self.make("present")]
        report = batchcompare.compare(self.rep, paths)
        self.check_results(report, paths, [UNKNOWN, UNKNOWN, SAME])

    def test_hard_link_to_representative_is_not_an_independent_copy(self):
        alias = self.root / "alias"
        try:
            os.link(self.rep, alias)
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES, errno.ENOTSUP, errno.ENOSYS):
                self.skipTest(f"hard links unavailable ({exc.errno})")
            raise
        self.assertTrue(alias.samefile(self.rep))
        report = batchcompare.compare(self.rep, [alias])
        self.check_results(report, [alias], [UNKNOWN])

    def test_valid_and_invalid_arguments(self):
        paths = [self.make("copy")]
        for size in (None, 1, 16 * 1024 * 1024):
            with self.subTest(size=size):
                report = batchcompare.compare(self.rep, paths, block_size=size)
                self.check_results(report, paths, [SAME])
                self.assertTrue(1 <= report.block_size <= 16 * 1024 * 1024)
                if size is not None:
                    self.assertEqual(report.block_size, size)
        with self.assertRaises(ValueError):
            batchcompare.compare(self.rep, [])
        for option, values in (("block_size", (0, -1, 16 * 1024 * 1024 + 1, True, 1.5)),
                               ("batch_size", (0, -1, 9, True, 1.5)),
                               ("expected", ([], [stamp(self.rep)]))):
            for value in values:
                with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                    batchcompare.compare(self.rep, paths, **{option: value})

    def test_cli_complete_partial_and_usage_error(self):
        same = self.make("same name")
        other = self.make("other", DATA[:-1] + b"!")
        for code, paths, width in ((0, [same, other], 8),
                                   (3, [same, self.root / "absent"], 8),
                                   (2, [same], 9)):
            with self.subTest(code=code):
                process = subprocess.run(
                    [sys.executable, "-B", batchcompare.__file__, self.rep, *paths,
                     "--batch-size", str(width), "--block-size", "4"],
                    capture_output=True, timeout=10,
                )
                self.assertEqual(process.returncode, code, process.stderr)
                if code == 2:
                    continue
                report = json.loads(process.stdout)
                self.assertIs(report["complete"], code == 0)
                self.assertIs(report["representative_valid"], True)
                self.assertEqual(report["block_size"], 4)
                self.assertEqual([r["path"] for r in report["results"]], list(map(str, paths)))
                self.assertEqual([r["status"] for r in report["results"]],
                                 [SAME, OTHER if code == 0 else UNKNOWN])


if __name__ == "__main__":
    unittest.main()
