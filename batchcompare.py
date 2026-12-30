"""Compare explicit candidate files with a representative, one block per batch."""
import argparse
from contextlib import ExitStack
from dataclasses import asdict, dataclass
import errno
import json
import os
from os import read as _read
from pathlib import Path
import sys
from typing import Iterable, Sequence

from fileprobe import MAX_BLOCK, RootGuard, Stamp, _Change, _Skip, _opened, _revalidate_path, _stamp

__version__ = "0.2.0"
PathArg = str | os.PathLike[str]
_ACCESS = (OSError, _Skip, _Change)


@dataclass(frozen=True)
class Pair:
    path: str
    status: str
    reason: str | None
    stamp: Stamp | None


@dataclass(frozen=True)
class Comparison:
    representative: str
    representative_stamp: Stamp | None
    representative_valid: bool
    complete: bool
    results: tuple[Pair, ...]
    bytes_read: int
    batches: int
    block_size: int
    batch_size: int


@dataclass(frozen=True)
class _Source:
    path: Path
    fd: int
    stamp: Stamp
    guard: RootGuard | None

    def validate(self) -> None:
        if _stamp(os.fstat(self.fd)) != self.stamp:
            raise _Change("metadata_changed")
        _revalidate_path(self.path, self.stamp, self.guard)


class _Capacity(Exception):
    """Retry a smaller unopened batch without interpreting descriptor pressure."""


def _open(stack: ExitStack, name: str, expected: Stamp | None,
          guard: RootGuard | None) -> _Source:
    if not name or "\x00" in name or ".." in Path(name).parts:
        raise _Skip("unsupported_path")
    path = Path(name).absolute()
    if not path.name:
        raise _Skip("not_regular")
    fd, stamp = stack.enter_context(_opened(path, guard))
    if not stamp.inode:
        raise _Skip("unknown_identity")
    if expected is not None and stamp != expected:
        raise _Change("stale_observation")
    return _Source(path, fd, stamp, guard)


def _reason(exc: Exception) -> str:
    if isinstance(exc, OSError):
        return errno.errorcode.get(exc.errno, "OS_ERROR")
    return str(exc)


@dataclass
class _Meter:
    total: int = 0

    def read(self, source: _Source, length: int) -> bytes:
        data = _read(source.fd, length)
        self.total += len(data)
        return data

    def block(self, source: _Source, length: int) -> bytes:
        data = self.read(source, length)
        if len(data) == length:
            return data
        parts = bytearray(data)
        while len(parts) < length:
            if not data:
                raise _Change("early_eof")
            data = self.read(source, length - len(parts))
            parts.extend(data)
        return bytes(parts)

    def end(self, source: _Source) -> None:
        if self.read(source, 1):
            raise _Change("extra_byte")


def _batch(stack: ExitStack, ref: _Source, names: list[str], expected: Sequence[Stamp | None],
           width: int, meter: _Meter) -> list[Pair]:
    opened: dict[int, _Source] = {}
    active: set[int] = set()
    outcomes: dict[int, Pair] = {}
    for i, name in enumerate(names):
        try:
            candidate = _open(stack, name, expected[i], ref.guard)
            other = candidate.stamp
            if (other.device, other.inode) == (ref.stamp.device, ref.stamp.inode):
                raise _Skip("same_physical_file")
            opened[i] = candidate
            if other.size != ref.stamp.size:
                outcomes[i] = Pair(name, "DIFFERENT", "size", other)
            else:
                active.add(i)
        except _ACCESS as exc:
            if (isinstance(exc, OSError) and exc.errno == errno.EMFILE
                    and len(names) > 1):
                raise _Capacity from exc
            outcomes[i] = Pair(name, "UNVERIFIABLE", _reason(exc), None)

    remaining = ref.stamp.size
    while remaining and active:
        take = min(width, remaining)
        block = meter.block(ref, take)
        remaining -= take
        for i in sorted(active):
            source = opened[i]
            try:
                if block != meter.block(source, take):
                    outcomes[i] = Pair(names[i], "DIFFERENT", "content", source.stamp)
                    active.remove(i)
            except _ACCESS as exc:
                outcomes[i] = Pair(names[i], "UNVERIFIABLE", _reason(exc), None)
                active.remove(i)

    if active:
        meter.end(ref)
    for i, source in opened.items():
        try:
            if i in active:
                meter.end(source)
                outcomes[i] = Pair(names[i], "EQUAL", None, source.stamp)
            # Even an early mismatch is provisional until the exit checks.
            source.validate()
        except _ACCESS as exc:
            outcomes[i] = Pair(names[i], "UNVERIFIABLE", _reason(exc), None)
    ref.validate()
    return [outcomes[i] for i in range(len(names))]


def compare(representative: PathArg, candidates: Iterable[PathArg], *,
            block_size: int | None = None, batch_size: int = 8,
            expected: Sequence[Stamp] | None = None,
            guard: RootGuard | None = None) -> Comparison:
    """Compare paths in order. Optional stamps bind both sides to prior observations."""
    if type(batch_size) is not int or not 1 <= batch_size <= 8:
        raise ValueError("batch_size must be between 1 and 8")
    if block_size is not None and (type(block_size) is not int or not 1 <= block_size <= MAX_BLOCK):
        raise ValueError(f"block_size must be between 1 and {MAX_BLOCK} bytes")
    if isinstance(candidates, (str, bytes, os.PathLike)):
        raise ValueError("supply a sequence of candidates")
    name = os.fsdecode(representative)
    names = [os.fsdecode(p) for p in candidates]
    if not names:
        raise ValueError("at least one candidate is required")
    if expected is not None:
        if len(expected) != len(names) + 1 or any(not isinstance(s, Stamp) for s in expected):
            raise ValueError("supply one Stamp for the representative and each candidate")
        stamps = tuple(expected)
    else:
        stamps = (None,) * (1 + len(names))

    meter = _Meter()
    pairs: list[Pair] = []
    batches = 0
    limit = batch_size
    width = block_size or (64 << 10)
    reference = stamps[0]
    try:
        while len(pairs) < len(names):
            index = len(pairs)
            group = names[index:index + limit]
            try:
                with ExitStack() as stack:
                    ref = _open(stack, name, reference, guard)
                    if reference is None:
                        reference = ref.stamp
                    if block_size is None:
                        width = (64 << 10) if reference.size < (4 << 20) else (256 << 10)
                    trial = _batch(stack, ref, group, stamps[index + 1:index + 1 + len(group)],
                                   width, meter)
            except _Capacity:
                limit = max(1, len(group) // 2)
                continue
            pairs.extend(trial)
            batches += 1
    except _ACCESS as exc:
        # A representative failure or uncertain close affects all decisions,
        # including candidates rejected in an earlier batch.
        problem = "batch_or_representative_" + _reason(exc)
        rejected = tuple(Pair(path, "UNVERIFIABLE", problem, None) for path in names)
        return Comparison(name, reference, False, False, rejected, meter.total, batches,
                          width, batch_size)
    complete = all(pair.status != "UNVERIFIABLE" for pair in pairs)
    return Comparison(name, reference, True, complete, tuple(pairs), meter.total, batches,
                      width, batch_size)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("representative", metavar="REPRESENTATIVE")
    parser.add_argument("candidates", nargs="+", metavar="CANDIDATE")
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--block-size", type=int)
    args = parser.parse_args(argv)
    try:
        report = compare(args.representative, args.candidates, block_size=args.block_size,
                         batch_size=args.batch_size)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(dict(version=__version__, **asdict(report))))
    return 0 if report.complete else 3


if __name__ == "__main__":
    sys.exit(main())
