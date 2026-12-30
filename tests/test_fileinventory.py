"""Discovery, physical identity and recovery in a private directory tree."""

import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import fileinventory


def altered(info, **changes):
    """Keep the original nanosecond fields when changing one stat attribute."""
    fields = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
    return SimpleNamespace(**(fields | changes))


class InventoryTests(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.work = Path(private.name).resolve()
        self.root = self.work / "input tree"
        self.root.mkdir()

    def create(self, name, data=b"x"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def hardlink(self, source, name):
        alias = self.root / name
        try:
            alias.hardlink_to(source)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM, errno.ENOTSUP, errno.ENOSYS):
                self.skipTest(f"hard link creation denied or unsupported ({exc.errno})")
            raise
        return alias

    def assert_identities(self, report, paths, size, *, simulated=None):
        self.assertCountEqual([group.paths for group in report.identities], paths)
        self.assertEqual(report.logical_bytes, size)
        physical = set()
        for group in report.identities:
            key = group.stamp.device, group.stamp.inode
            self.assertNotIn(key, physical)
            physical.add(key)
            for name in group.paths:
                physical_name = simulated.get(name, name) if simulated else name
                info = (self.root / physical_name).stat()
                self.assertEqual(key, (info.st_dev, info.st_ino))
                self.assertEqual(group.stamp.size, info.st_size)

    def create_six(self):
        self.create("sub/f", b"")
        self.create("sub/c", b"1234")
        self.create("e", b"")
        self.create("d", b"WXYZ")
        self.create("b", b"ABCD")
        return self.create("a", b"ABCD")

    def assert_six(self, paths_for_a, *, simulated=None):
        report = fileinventory.discover(self.root)
        self.assertTrue(report.complete)
        self.assertTrue(report.root_ok)
        expected = [paths_for_a, ("b",), ("d",), ("e",), ("sub/c",), ("sub/f",)]
        self.assert_identities(report, expected, 16, simulated=simulated)
        files = [entry for entry in report.entries if entry.kind == "file"]
        paths = sorted(p for group in expected for p in group)
        self.assertEqual([entry.path for entry in files], paths)
        for entry in files:
            self.assertEqual(entry.status, "ok")
            self.assertIsNotNone(entry.stamp)
        names = fileinventory._names

        def reverse(directory, stamp):
            return names(directory, stamp)[::-1]

        with patch.object(fileinventory, "_names", reverse):
            self.assertEqual(report, fileinventory.discover(self.root))

    def test_six_identities_seven_paths(self):
        self.hardlink(self.create_six(), "sub/alias")
        self.assert_six(("a", "sub/alias"))

    def test_six_identities_with_simulated_alias(self):
        source = self.create_six()
        self.assert_six(("a",))
        alias = self.create("sub/alias", b"ABCD")
        lookup = fileinventory._lookup

        def shared_identity(path):
            return lookup(source if path == alias else path)

        with patch.object(fileinventory, "_lookup", shared_identity):
            self.assert_six(("a", "sub/alias"), simulated={"sub/alias": "a"})

    def test_exclusions_match_only_exact_directory_names_at_any_depth(self):
        for name in ("cache/hidden", "sub/cache/hidden", "sub/cache-old/x", "other/cache"):
            self.create(name)
        report = fileinventory.discover(self.root, exclude=("cache",))
        self.assertTrue(report.complete)
        self.assert_identities(report, [("other/cache",), ("sub/cache-old/x",)], 2)
        excluded = [row.path for row in report.entries if row.status == "excluded"]
        self.assertCountEqual(excluded, ["cache", "sub/cache"])
        self.assertFalse(any("hidden" in row.path for row in report.entries))

    def test_invalid_exclusions_are_not_silently_ignored(self):
        for invalid in ("cache", ("",), ("..",), ("nested/name",), ("nested\\name",)):
            with self.subTest(exclude=invalid), self.assertRaises(ValueError):
                fileinventory.discover(self.root, exclude=invalid)

    def test_empty_root_and_invalid_roots_are_distinct(self):
        empty = fileinventory.discover(self.root)
        self.assertTrue(empty.root_ok and empty.complete)
        self.assertFalse(empty.entries)
        self.assert_identities(empty, [], 0)
        for root in (self.root / "missing", self.create("regular")):
            with self.subTest(root=root.name):
                report = fileinventory.discover(root)
                self.assertFalse(report.root_ok)
                self.assertFalse(report.complete)
                self.assert_identities(report, [], 0)
                self.assertEqual([row.path for row in report.entries], ["."])
                self.assertTrue(report.entries[0].reason)

    def test_access_denied_at_branch_or_root(self):
        self.create("blocked/file")
        self.create("visible")
        names = fileinventory._names

        def restrict(directory, stamp):
            if directory == denied:
                raise PermissionError(errno.EACCES, "injected directory denial")
            return names(directory, stamp)

        for denied in (self.root / "blocked", self.root):
            with self.subTest(directory=denied.name), patch.object(fileinventory, "_names", restrict):
                report = fileinventory.discover(self.root)
                self.assertFalse(report.complete)
                self.assertEqual(report.root_ok, denied != self.root)
                errors = [row.path for row in report.entries if row.status == "error"]
                self.assertEqual(errors, [denied.relative_to(self.root).as_posix()])
                self.assertNotIn("blocked/file", [row.path for row in report.entries])
                if denied == self.root:
                    self.assert_identities(report, [], 0)
                else:
                    self.assert_identities(report, [("visible",)], 1)

    def test_unreadable_alias_does_not_invalidate_verified_path(self):
        alias = self.hardlink(self.create("a", b"ABCD"), "b")
        lookup = fileinventory._lookup

        def denied(path):
            if path == alias:
                raise PermissionError(errno.EACCES, "injected lookup denial")
            return lookup(path)

        with patch.object(fileinventory, "_lookup", denied):
            report = fileinventory.discover(self.root)
        self.assertTrue(report.root_ok)
        self.assertFalse(report.complete)
        self.assert_identities(report, [("a",)], 4)
        row, = [e for e in report.entries if e.path == "b"]
        self.assertEqual(row.status, "error")
        self.assertIsNone(row.stamp)
        self.assertTrue(row.reason)
        self.assert_identities(fileinventory.discover(self.root), [("a", "b")], 4)

    def test_unknown_inode_is_never_used_as_identity(self):
        target = self.create("unknown")
        self.create("known")
        lookup = fileinventory._lookup

        def unknown(path):
            info = lookup(path)
            return altered(info, st_ino=0) if path == target else info

        with patch.object(fileinventory, "_lookup", unknown):
            report = fileinventory.discover(self.root)
        self.assertFalse(report.complete)
        self.assert_identities(report, [("known",)], 1)
        row, = [e for e in report.entries if e.path == "unknown"]
        self.assertNotEqual(row.status, "ok")
        self.assertTrue(row.reason)

    def test_persistent_conflict_between_aliases_rejects_whole_identity(self):
        alias = self.hardlink(self.create("a"), "b")
        self.create("independent")
        lookup = fileinventory._lookup

        def inconsistent(path):
            info = lookup(path)
            return altered(info, st_size=2) if path == alias else info

        with patch.object(fileinventory, "_lookup", inconsistent):
            report = fileinventory.discover(self.root)
        self.assertFalse(report.complete)
        self.assert_identities(report, [("independent",)], 1)
        self.assertCountEqual([r.path for r in report.entries if r.status == "changed"], ["a", "b"])
        self.assert_identities(fileinventory.discover(self.root), [("a", "b"), ("independent",)], 2)

    def test_simulated_alias_with_persistently_incompatible_metadata(self):
        source = self.create("a")
        alias = self.create("b")
        lookup = fileinventory._lookup

        def conflicting(path):
            if path == alias:
                return altered(lookup(source), st_size=2)
            return lookup(path)

        with patch.object(fileinventory, "_lookup", conflicting):
            report = fileinventory.discover(self.root)
        self.assertFalse(report.complete)
        self.assert_identities(report, [], 0)
        self.assertCountEqual([r.path for r in report.entries if r.status == "changed"], ["a", "b"])

    def test_late_conflict_voids_previously_checked_alias(self):
        source = self.create("a")
        alias = self.create("b")
        lookup = fileinventory._lookup
        order = []

        def late_change(path):
            if path in (source, alias):
                order.append(path.name)
            if path == alias:
                info = lookup(source)
                return altered(info, st_size=2) if order.count("b") == 2 else info
            return lookup(path)

        with patch.object(fileinventory, "_lookup", late_change):
            report = fileinventory.discover(self.root)
            self.assertEqual(order[:4], ["a", "b", "a", "b"])
            self.assertFalse(report.complete)
            self.assert_identities(report, [], 0)
            self.assertCountEqual([r.path for r in report.entries if r.status == "changed"], ["a", "b"])
            self.assertTrue(all(row.stamp is None for row in report.entries))
            stable = fileinventory.discover(self.root)
            self.assertTrue(stable.complete)
            self.assert_identities(stable, [("a", "b")], 1, simulated={"b": "a"})

    def test_size_changed_between_checks_needs_a_fresh_pass(self):
        target = self.create("item")
        lookup = fileinventory._lookup

        def grow(path):
            info = lookup(path)
            if path == target and info.st_size == 1:
                target.write_bytes(b"xx")
            return info

        with patch.object(fileinventory, "_lookup", grow):
            report = fileinventory.discover(self.root)
        self.assertFalse(report.complete)
        row, = [e for e in report.entries if e.path == "item"]
        self.assertEqual(row.status, "changed")
        self.assert_identities(report, [], 0)
        self.assert_identities(fileinventory.discover(self.root), [("item",)], 2)

    def test_replacement_is_rechecked_before_use(self):
        target = self.create("item")
        lookup = fileinventory._lookup
        for replacements in (1, 2):
            with self.subTest(replacements=replacements):
                pending = [self.work / str(i) for i in range(replacements)]
                for other in pending:
                    other.write_bytes(b"x")
                checks = 0

                def swap(path):
                    nonlocal checks
                    info = lookup(path)
                    if path == target:
                        checks += 1
                        if pending:
                            pending.pop().replace(target)
                            self.assertFalse(os.path.samestat(info, target.stat()))
                    return info

                with patch.object(fileinventory, "_lookup", swap):
                    report = fileinventory.discover(self.root)
                self.assertGreaterEqual(checks, 3)
                self.assertFalse(report.complete)
                row, = [e for e in report.entries if e.path == "item"]
                self.assertEqual(row.status, "changed")
                if replacements == 1:
                    self.assertEqual(row.reason, "replacement_rechecked")
                    self.assert_identities(report, [("item",)], 1)
                else:
                    self.assert_identities(report, [], 0)
                stable = fileinventory.discover(self.root)
                self.assertTrue(stable.complete)
                self.assert_identities(stable, [("item",)], 1)

    def test_links_outside_root_are_recorded_without_following_them(self):
        outside = self.work / "sibling"
        outside.mkdir()
        target = outside / "private"
        target.write_bytes(b"x")
        try:
            (self.root / "dir").symlink_to(outside, target_is_directory=True)
            (self.root / "leaf").symlink_to(target)
        except NotImplementedError:
            self.skipTest("symlink creation unavailable")
        except OSError as exc:
            if (getattr(exc, "winerror", None) == 1314
                    or exc.errno in (errno.EPERM, errno.EACCES, errno.ENOTSUP)):
                self.skipTest(f"symlink creation denied or unsupported ({exc.errno})")
            raise
        report = fileinventory.discover(self.root)
        self.assertTrue(report.complete)
        self.assert_identities(report, [], 0)
        self.assertCountEqual([r.path for r in report.entries], ["dir", "leaf"])
        for row in report.entries:
            self.assertEqual((row.kind, row.status), ("symlink", "skipped"))

    def cli(self, expected, *args):
        result = subprocess.run(
            [sys.executable, "-B", fileinventory.__file__, *args],
            capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        if expected != 2:
            return json.loads(result.stdout)

    def test_cli_exclusions_and_exit_codes(self):
        self.create("cache/a")
        self.create("nested/tmp/b")
        self.create("keep")
        complete = self.cli(0, self.root, "--exclude", "cache,tmp")
        self.assertTrue(complete["root_ok"] and complete["complete"])
        self.assertEqual(complete["logical_bytes"], 1)
        self.assertEqual([i["paths"] for i in complete["identities"]], [["keep"]])
        partial = self.cli(3, self.root / "missing")
        self.assertFalse(partial["complete"])
        self.assertFalse(partial["root_ok"])
        self.cli(2)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires POSIX FIFO support")
    def test_fifo_is_classified_without_waiting_for_a_writer(self):
        os.mkfifo(self.root / "pipe")
        result = self.cli(0, self.root)
        row, = result["entries"]
        self.assertEqual((row["kind"], row["status"]), ("special", "skipped"))
        self.assertFalse(result["identities"])
        self.assertEqual(result["logical_bytes"], 0)
