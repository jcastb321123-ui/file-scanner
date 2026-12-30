"""Contract tests for fileprobe, using only private temporary files."""

import errno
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


DATA = b"\x00\r\n\x1a" + bytes(range(12))
POLICIES = ("end", "midpoint", "block")


class FileProbeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.path = self.root / "source dir" / "sample.bin"
        self.path.parent.mkdir()

    def assert_valid(self, result, data):
        self.assertEqual(result.status, "ok", result.reason)
        self.assertEqual(result.bytes_read, len(data))
        self.assertEqual(result.digest, hashlib.sha256(data).hexdigest())
        self.assertGreaterEqual(result.elapsed_ns, 0)

    def assert_rejected(self, result, *statuses):
        self.assertIn(result.status, statuses)
        self.assertIsNone(result.digest)

    def observe_with(self, read, policy="end"):
        """Inject events by read number. Check closure before any new open."""
        descriptors = set()
        calls = consumed = 0

        def controlled(fd, count):
            nonlocal calls, consumed
            calls += 1
            self.assertLessEqual(calls, 20, "unexpected read loop")
            self.assertTrue(0 < count <= 4)
            descriptors.add(fd)
            chunk = read(fd, count, calls)
            consumed += len(chunk)
            return chunk

        with patch.object(fileprobe, "_read", controlled):
            result = fileprobe.observe(self.path, policy=policy, block_size=4)
        self.assertTrue(descriptors, "read event was never reached")
        for fd in descriptors:
            with self.assertRaises(OSError) as closed:
                os.fstat(fd)
            self.assertEqual(closed.exception.errno, errno.EBADF)
        self.assertEqual(result.bytes_read, consumed)
        return result

    def test_empty_binary_and_block_boundaries(self):
        for size in (0, 1, 3, 4, 5, 7, 8, 9, 15, 16):
            data = DATA[:size]
            self.path.write_bytes(data)
            for policy in POLICIES:
                with self.subTest(size=size, policy=policy):
                    result = fileprobe.observe(self.path, policy=policy, block_size=4)
                    self.assert_valid(result, data)
                    if size in (15, 16):
                        expected = {"end": 1, "midpoint": 2, "block": 4}
                        self.assertEqual(result.checks, expected[policy])
        self.assertEqual(self.path.read_bytes(), DATA)

    def test_short_reads_complete_logical_blocks(self):
        self.path.write_bytes(DATA)

        def short(fd, count, call):
            return os.read(fd, min(count, 2))

        for policy, checks in (("end", 1), ("midpoint", 2), ("block", 4)):
            with self.subTest(policy=policy):
                result = self.observe_with(short, policy)
                self.assert_valid(result, DATA)
                self.assertEqual(result.checks, checks)

    def test_read_failure_and_recovery(self):
        self.path.write_bytes(DATA)

        def fail(fd, count, call):
            if call == 2:
                raise OSError(errno.EIO, "injected read failure")
            return os.read(fd, count)

        result = self.observe_with(fail)
        self.assert_rejected(result, "error")
        self.assertEqual(result.bytes_read, 4)
        self.assert_valid(fileprobe.observe(self.path), DATA)

    def test_premature_eof_despite_unchanged_metadata(self):
        self.path.write_bytes(DATA)

        def premature(fd, count, call):
            return b"" if call == 2 else os.read(fd, count)

        result = self.observe_with(premature)
        self.assert_rejected(result, "changed")
        self.assertEqual(result.bytes_read, 4)

    def test_extra_byte_despite_unchanged_metadata(self):
        self.path.write_bytes(DATA)

        def extra(fd, count, call):
            chunk = os.read(fd, count)
            if chunk:
                return chunk
            self.assertEqual(count, 1)
            return b"!"

        result = self.observe_with(extra)
        self.assert_rejected(result, "changed")
        self.assertEqual(result.bytes_read, len(DATA) + 1)

    def test_growth_stops_at_first_check_or_eof_probe(self):
        def grow(fd, count, call):
            chunk = os.read(fd, count)
            if call == 1:
                with self.path.open("ab") as stream:
                    stream.write(b"more")
            return chunk

        for policy, expected in (("block", (4,)), ("midpoint", (8,)), ("end", (16, 17))):
            with self.subTest(policy=policy):
                self.path.write_bytes(DATA)
                result = self.observe_with(grow, policy)
                self.assert_rejected(result, "changed")
                self.assertIn(result.bytes_read, expected)
                self.assert_valid(fileprobe.observe(self.path), DATA + b"more")

    @unittest.skipUnless(os.name == "posix", "requires renaming an open directory tree")
    def test_parent_replaced_while_original_file_remains_open(self):
        self.path.write_bytes(DATA)

        def replace_parent(fd, count, call):
            chunk = os.read(fd, count)
            if call == 1:
                self.path.parent.rename(self.root / "original")
                self.path.parent.mkdir()
                self.path.write_bytes(DATA)
                self.assertFalse(os.path.samestat(os.fstat(fd), self.path.stat()))
            return chunk

        self.assert_rejected(self.observe_with(replace_parent), "changed")
        self.assert_valid(fileprobe.observe(self.path), DATA)

    def test_absence_then_reappearance_and_directory_rejection(self):
        self.assert_rejected(fileprobe.observe(self.path), "error")
        self.path.write_bytes(DATA)
        self.assert_valid(fileprobe.observe(self.path), DATA)
        self.assert_rejected(fileprobe.observe(self.path.parent), "skipped", "error")

    def test_symlinks_at_leaf_and_in_parent(self):
        self.path.write_bytes(DATA)
        for target in (self.path, self.path.parent):
            with self.subTest(target=target.name):
                link = self.root / ("alias-" + target.name)
                try:
                    link.symlink_to(target, target_is_directory=target.is_dir())
                except NotImplementedError:
                    self.skipTest("symlink creation unavailable")
                except OSError as exc:
                    if (getattr(exc, "winerror", None) == 1314
                            or exc.errno in (errno.EPERM, errno.EACCES, errno.ENOTSUP)):
                        self.skipTest(f"symlink creation denied or unsupported ({exc.errno})")
                    raise
                path = link if target == self.path else link / self.path.name
                self.assert_rejected(fileprobe.observe(path), "skipped", "error")

    def test_invalid_options(self):
        self.path.write_bytes(DATA)
        for options in ({"block_size": 0}, {"block_size": -1}, {"policy": "never"}):
            with self.subTest(**options), self.assertRaises(ValueError):
                fileprobe.observe(self.path, **options)

    def run_cli(self, code, *paths):
        process = subprocess.run(
            [sys.executable, "-B", fileprobe.__file__, "--policy", "midpoint",
             "--block-size", "4", *paths],
            capture_output=True, timeout=10,
        )
        self.assertEqual(process.returncode, code, process.stderr)
        report = json.loads(process.stdout)
        self.assertIs(report["complete"], code == 0)
        self.assertEqual(len(report["results"]), len(paths))
        return report["results"]

    def test_cli_complete_and_partial(self):
        self.path.write_bytes(DATA)
        self.assertEqual(self.run_cli(0, self.path)[0]["status"], "ok")
        mixed = self.run_cli(3, self.path, self.root / "missing")
        self.assertCountEqual([row["status"] for row in mixed], ["ok", "error"])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX FIFO support")
    def test_fifo_without_writer_does_not_block(self):
        os.mkfifo(self.path)
        row, = self.run_cli(3, self.path)
        self.assertIn(row["status"], ("skipped", "error"))
        self.assertIsNone(row["digest"])


if __name__ == "__main__":
    unittest.main()
