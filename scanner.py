"""Scan files and query exact duplicate groups in a local inventory."""
import sys
if __name__ == "__main__":
    sys.dont_write_bytecode = True

import argparse
import json
import os
from pathlib import Path
import sqlite3

import scanengine
import scanstore

__version__ = "0.2.0"


def _options(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("scan", "report", "duplicates"):
        action = commands.add_parser(name)
        action.add_argument("--db", type=Path, default=Path("scanner.sqlite3"),
                            help="local database, outside the input tree")
        action.add_argument("--format", choices=("json",), default="json")
        if name == "scan":
            action.add_argument("root", metavar="ROOT")
            action.add_argument("--exclude", action="append", default=[], metavar="NAME[,NAME]")
            action.add_argument("--exclude-ext", action="append", default=[], metavar=".EXT[,.EXT]")
            action.add_argument("--batch-size", type=int, default=8, choices=range(1, 9))
        else:
            action.add_argument("--root", help="exact absolute root printed by scan")
    return parser.parse_args(None if argv is None else list(map(os.fspath, argv)))


def _split(items):
    return tuple(value for item in items for value in item.split(","))


def main(argv=None):
    args = _options(argv)
    try:
        if args.command == "scan":
            if not args.root or ".." in Path(args.root).parts:
                raise ValueError("use a non-empty root without parent traversal")
            root = Path(args.root)
            db = scanstore.storage_path(args.db, root)
            result = scanengine.collect(root, exclude=_split(args.exclude),
                                        exclude_ext=_split(args.exclude_ext),
                                        batch_size=args.batch_size)
            scanstore.publish(db, result)
            doc = result.summary()
            code = 0 if doc["complete"] else 3
        else:
            doc = scanstore.read_published(args.db, args.root,
                                           duplicates=args.command == "duplicates")
            code = 0
    except ValueError as exc:
        print(f"{args.command}: {exc}", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, RuntimeError) as exc:
        print(f"{args.command}: {exc}", file=sys.stderr)
        return 1
    try:
        print(json.dumps(doc), flush=True)
    except OSError:
        print(f"output incomplete for run {doc['run_id']}", file=sys.stderr)
        return 1
    return code


if __name__ == "__main__":
    sys.exit(main())
