"""Run a self-contained FileScanner example using only temporary sample files."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile


SCANNER = Path(__file__).resolve().with_name("scanner.py")


def run_scanner(database, command, *args):
    """Call the same CLI a user would run and decode its JSON output."""
    result = subprocess.run(
        [sys.executable, "-B", SCANNER, command, *args, "--db", database],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if result.returncode:
        reason = result.stderr.strip() or "scan incomplete or unavailable"
        raise RuntimeError(f"{command} exited with {result.returncode}: {reason}")
    return json.loads(result.stdout)


def main():
    with tempfile.TemporaryDirectory(prefix="file-scanner-demo-") as directory:
        work = Path(directory)
        source = work / "documents"
        database = work / "inventory.sqlite3"
        source.mkdir()
        samples = {
            "notes.txt": b"ABCD",
            "notes-copy.txt": b"ABCD",
            "other.txt": b"WXYZ",
            "empty.txt": b"",
        }
        for name, contents in samples.items():
            (source / name).write_bytes(contents)

        scan = run_scanner(database, "scan", source)
        # Only the demo's temporary tree moves. FileScanner never moves files.
        source.rename(work / "offline")
        report = run_scanner(database, "report")
        duplicates = run_scanner(database, "duplicates")
        if not (scan["run_id"] == report["run_id"] == duplicates["run_id"]):
            raise RuntimeError("The queries returned different scans.")

        print(f"Files in the saved inventory: {len(report['files'])}")
        print(f"Exact duplicate groups: {len(duplicates['groups'])}")
        for group in duplicates["groups"]:
            names = sorted(path for item in group["members"] for path in item["paths"])
            print("  " + " = ".join(names))
        print(f"Redundant logical bytes: {duplicates['totals']['redundant_bytes']}")


if __name__ == "__main__":
    main()
