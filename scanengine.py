"""Run a bounded, read-only scan. Only verified observations enter partitions."""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field, replace
import os
from pathlib import Path
import time
from uuid import uuid4

import batchcompare
import fileinventory as inventory
import fileprobe
from fileprobe import RootGuard, Stamp
from grouping import File, partition

Physical = tuple[int, int]
Key = tuple[int, str]


@dataclass
class Result:
    root: str
    filters: dict[str, list[str]]
    started_ns: int
    run_id: str = field(default_factory=lambda: uuid4().hex)
    finished_ns: int = 0
    files: list[File] = field(default_factory=list)
    groups: list[list[int]] = field(default_factory=list)
    entries: list[dict] = field(default_factory=list)
    issues: list[dict] = field(default_factory=list)
    hash_attempts: int = 0
    hash_bytes: int = 0
    comparison_bytes: int = 0
    batches: int = 0

    def issue(self, path: str, operation: str, reason: str,
              *, unresolved: bool = True, ref: int | None = None) -> None:
        self.issues.append(dict(path=path, operation=operation, reason=reason,
                                unresolved=unresolved, ref=ref))

    def summary(self) -> dict:
        sizes = {f.ref: f.stamp.size for f in self.files}
        totals = dict(paths=sum(len(f.paths) for f in self.files),
                      identities=len(self.files), logical_bytes=sum(sizes.values()),
                      hashes=len(self.files), hash_attempts=self.hash_attempts,
                      hash_bytes=self.hash_bytes, comparison_bytes=self.comparison_bytes,
                      batches=self.batches, groups=len(self.groups),
                      redundant_bytes=sum((len(g)-1)*sizes[g[0]] for g in self.groups))
        return dict(root=self.root, run_id=self.run_id, started_ns=self.started_ns,
                    finished_ns=self.finished_ns, filters=self.filters, totals=totals,
                    complete=not any(i["unresolved"] for i in self.issues),
                    issues=self.issues)


def capacity() -> int:
    """Safe estimate for a single sequential batch, including its representative."""
    if os.name == "nt":
        return 9
    import resource
    limit, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    if limit == resource.RLIM_INFINITY:
        return 9
    try:
        # listdir counts its own descriptor. Err on the conservative side.
        occupied = len(os.listdir("/proc/self/fd"))
    except OSError:
        occupied = 8
    # Four spare descriptors, two for transient directory walks and one
    # retained parent per file. BatchCompare also reacts to actual EMFILE.
    return max(0, min(9, (limit - occupied - 4 - 2) // 2))


def _id(stamp: Stamp) -> Physical:
    return stamp.device, stamp.inode


def _resource_error(reason: str) -> bool:
    return reason.endswith(("EMFILE", "ENFILE"))


class _Scan:
    def __init__(self, tree: inventory.Inventory, result: Result, batch_size: int):
        if not tree.root_ok or tree.root_stamp is None:
            raise OSError("root unavailable: " + (tree.entries[0].reason or "unknown"))
        self.root = Path(tree.root)
        self.guard = RootGuard(self.root, tree.root_stamp)
        self.result = result
        self.batch_size = batch_size
        self.attempts: dict[Physical, int] = defaultdict(int)
        self.replaced: set[str] = set()
        self.queue = deque(tree.identities)
        self.files: dict[Physical, File] = {}
        self.buckets: dict[Key, dict[Physical, File]] = defaultdict(dict)
        self.dirty: dict[Key, None] = {}
        self.groups: dict[Key, list[list[int]]] = {}
        for entry in tree.entries:
            if entry.kind != "file" or entry.status != "ok":
                result.entries.append(dict(path=entry.path, kind=entry.kind,
                                           status=entry.status, reason=entry.reason))
            if entry.reason == "replacement_rechecked":
                self.replaced.add(entry.path)
            if entry.status in ("error", "changed"):
                result.issue(entry.path, "discover", entry.reason or entry.status,
                             unresolved=entry.reason != "replacement_rechecked")

    def check_root(self) -> None:
        try:
            info = inventory._lookup(self.root)
        except fileprobe._Skip as exc:
            raise fileprobe.RootChanged("root path replaced") from exc
        if inventory._kind(info) != "directory":
            raise fileprobe.RootChanged("root unavailable")
        self.guard.check(info)

    def fresh(self, name: str) -> Stamp:
        path = self.root / name
        with fileprobe._parent(path, self.guard) as parent:
            stamp = fileprobe._entry(path, parent)
        if not stamp.inode:
            raise fileprobe._Skip("unknown_identity")
        return stamp

    def recover(self, identity: inventory.Identity, reason: str, operation: str,
                ref: int | None = None) -> None:
        """Reconcile remaining names. Each path and identity has a finite budget."""
        key = _id(identity.stamp)
        result = self.result
        result.issue(identity.paths[0], operation, reason, unresolved=False, ref=ref)
        remaining: list[str] = []
        stamps: set[Stamp] = set()
        for name in identity.paths:
            try:
                now = self.fresh(name)
                if _id(now) != key:
                    if name in self.replaced:
                        result.issue(name, "replace", "replacement_limit", ref=ref)
                        continue
                    self.replaced.add(name)
                    if self.fresh(name) != now:
                        result.issue(name, "replace", "unstable_replacement", ref=ref)
                        continue
                    result.issue(name, "replace", "replacement_rechecked",
                                 unresolved=False, ref=ref)
                    self.queue.append(inventory.Identity(now, (name,)))
                elif reason.endswith(("EACCES", "EPERM")) and name == identity.paths[0]:
                    result.issue(name, operation, "access_denied", ref=ref)
                else:
                    remaining.append(name)
                    stamps.add(now)
            except (OSError, fileprobe._Skip) as exc:
                result.issue(name, "revalidate", inventory._reason(exc), ref=ref)
        if not remaining:
            return
        if self.attempts[key] >= 2 or len(stamps) != 1 or _resource_error(reason):
            failure = ("observation_limit" if self.attempts[key] >= 2 else
                       "conflicting_metadata" if len(stamps) != 1 else "descriptor_limit")
            for name in remaining:
                result.issue(name, operation, failure, ref=ref)
            return
        self.queue.append(inventory.Identity(stamps.pop(), tuple(remaining)))

    def observe(self, identity: inventory.Identity) -> None:
        key = _id(identity.stamp)
        prior = self.files.get(key)
        if prior:
            # A replacement may point at an identity already in the inventory.
            paths = tuple(dict.fromkeys(prior.paths + identity.paths))
            if identity.stamp == prior.stamp:
                merged = replace(prior, paths=paths)
                self.files[key] = merged
                self.buckets[prior.key][key] = merged
            else:
                self.withdraw(prior)
                self.recover(inventory.Identity(prior.stamp, paths),
                             "conflicting_metadata", "merge", prior.ref)
            return
        if self.attempts[key] >= 2:
            for name in identity.paths:
                self.result.issue(name, "hash", "observation_limit")
            return
        self.check_root()
        name = identity.paths[0]
        self.attempts[key] += 1
        self.result.hash_attempts += 1
        obs = fileprobe.observe(self.root / name, expected=identity.stamp, guard=self.guard)
        self.result.hash_bytes += obs.bytes_read
        if obs.status != "ok" or obs.digest is None:
            self.recover(identity, obs.reason or obs.status, "hash")
            return
        f = File(self.result.hash_attempts, identity.stamp, identity.paths,
                 obs.digest, time.time_ns())
        self.files[key] = f
        self.buckets[f.key][key] = f
        self.dirty[f.key] = None

    def withdraw(self, f: File) -> None:
        key = _id(f.stamp)
        del self.files[key]
        del self.buckets[f.key][key]
        self.dirty[f.key] = None

    def compare(self, ref: File, rest: list[File]) -> batchcompare.Comparison:
        self.check_root()
        checked = batchcompare.compare(
            self.root / ref.paths[0], [self.root / f.paths[0] for f in rest],
            expected=[ref.stamp, *(f.stamp for f in rest)], guard=self.guard,
            batch_size=self.width)
        self.result.comparison_bytes += checked.bytes_read
        self.result.batches += checked.batches
        return checked

    def classify(self, key: Key) -> None:
        candidates = list(self.buckets[key].values())
        self.groups.pop(key, None)
        if len(candidates) < 2:
            return
        self.width = min(self.batch_size, capacity() - 1)
        if self.width < 1:
            for f in candidates:
                self.result.issue(f.paths[0], "compare", "descriptor_limit", ref=f.ref)
            return
        outcome = partition(candidates, self.compare)
        if not outcome.rebuild:
            self.groups[key] = [[f.ref for f in group] for group in outcome.classes
                                if len(group) > 1]
        for failure in outcome.failures:
            f = failure.file
            if _resource_error(failure.reason):
                affected = candidates if outcome.rebuild else [f]
                for member in affected:
                    self.result.issue(member.paths[0], "compare", failure.reason,
                                      ref=member.ref)
                continue
            self.withdraw(f)
            self.recover(inventory.Identity(f.stamp, f.paths), failure.reason,
                         failure.role, f.ref)
        if not outcome.rebuild:
            # Failed aspirants have no dependents. Only dirty the key again
            # if a successful new observation is actually added to it.
            self.dirty.pop(key, None)

    def finish(self) -> Result:
        while self.queue or self.dirty:
            while self.queue:
                self.observe(self.queue.popleft())
            if self.dirty:
                key, _ = self.dirty.popitem()
                self.classify(key)
        self.check_root()
        self.result.files = sorted(self.files.values(), key=lambda f: f.ref)
        self.result.groups = sorted(g for classes in self.groups.values() for g in classes)
        self.result.finished_ns = time.time_ns()
        return self.result


def collect(root: Path, *, exclude: tuple[str, ...] = (),
            exclude_ext: tuple[str, ...] = (), batch_size: int = 8) -> Result:
    if not 1 <= batch_size <= 8:
        raise ValueError("batch size must be between 1 and 8")
    started = time.time_ns()
    tree = inventory.discover(root, exclude=exclude, exclude_ext=exclude_ext)
    result = Result(tree.root, dict(exclude=list(tree.excluded_directories),
                                    exclude_ext=sorted(set(exclude_ext))), started)
    return _Scan(tree, result, batch_size).finish()
