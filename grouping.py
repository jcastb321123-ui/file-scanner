"""Exact duplicate classification. No filesystem or database dependencies."""
from collections.abc import Callable
from dataclasses import dataclass

from batchcompare import Comparison
from fileprobe import Stamp


@dataclass(frozen=True)
class File:
    ref: int
    stamp: Stamp
    paths: tuple[str, ...]
    sha256: str
    observed_ns: int

    @property
    def key(self) -> tuple[int, str]:
        return self.stamp.size, self.sha256


@dataclass(frozen=True)
class Failure:
    file: File
    reason: str
    role: str


@dataclass
class Partition:
    classes: list[list[File]]
    failures: list[Failure]
    rebuild: bool = False


Compare = Callable[[File, list[File]], Comparison]


def partition(candidates: list[File], compare: Compare) -> Partition:
    """Split one key into classes, retaining singletons until publication.

    A negative result can still match another negative result. A lost
    representative invalidates the entire provisional partition.
    """
    result = Partition([], [])
    pending = candidates
    while pending:
        ref, *rest = pending
        group = [ref]
        result.classes.append(group)
        if not rest:
            break
        check = compare(ref, rest)
        if not check.representative_valid:
            reason = check.results[0].reason or "representative_unavailable"
            result.failures.append(Failure(ref, reason, "representative"))
            result.classes.clear()
            result.rebuild = True
            return result
        pending = []
        for candidate, pair in zip(rest, check.results, strict=True):
            if pair.status == "EQUAL":
                group.append(candidate)
            elif pair.status == "DIFFERENT":
                pending.append(candidate)
            elif pair.status == "UNVERIFIABLE":
                result.failures.append(Failure(candidate, pair.reason or "unverified", "candidate"))
            else:
                raise ValueError("invalid comparison result")
    return result
