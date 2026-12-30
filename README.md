# FileScanner 0.2.0

[Guía en español](README.es.md) · [Run the demo](#try-it-without-scanning-your-own-files) · [Command reference](#quick-start) · [Tests](#platform-and-test-coverage)

**FileScanner is a working example of a shared Python core for file analysis.**
Its first application finds exact duplicates in a local directory, records an
inventory in SQLite and lets you query the results after the source goes offline.
The scanner reads the original files and writes its database outside the input
tree. It never deletes duplicates.

A backup folder provides a simple example. Two files can have different names
and identical contents. A third file can be the same size but contain different
data. The scanner uses size and SHA-256 to find candidates, then compares their
bytes to decide which files belong together.

## Try it without scanning your own files

Requires **Python 3.11+** with SQLite. There are no third-party runtime
dependencies. From a local copy of this repository, run the following command.
On Windows, use `python` or `py -3` in place of `python3`.

```sh
python3 -B demo.py
```

[The demo](demo.py) creates four temporary files, runs a scan, moves only its
own sample folder and queries the saved inventory from two new processes.
It removes the temporary workspace when it finishes.

```text
Files in the saved inventory: 4
Exact duplicate groups: 1
  notes-copy.txt = notes.txt
Redundant logical bytes: 4
```

`other.txt` is the same size as the two copies but contains different bytes.
The empty file also appears in the inventory.

## What the shared core can do

The reusable parts handle directory traversal, physical file identity,
content checks, comparison in batches and database publication. The application
decides what to report or what further decisions to make with those observations.

| Use case | Available in this version | Additional work for a different application |
|---|---|---|
| Find exact duplicates | Compare file contents, group copies and report redundant logical bytes | Choose a retention policy if a user wants to manage copies |
| Inventory a collection | Enumerate paths, file identities and sizes, or query the last published scan per root | Add business categories or custom export formats |
| Audit a backup | Read and hash each eligible file and record access problems | Preserve a trusted baseline and compare later scans against it |
| Compare folders before a migration | Inspect each tree and compare selected files | Match relative paths between roots and report additions, removals and changes |
| Organize documents | Supply paths, metadata and confirmed duplicate groups | Add classification rules, preview destinations and implement reversible operations |

The last three rows describe extension ideas. There is no automatic backup
validator, tree synchronization or file-moving command in this release.

**Development build.** Linux is the target platform. Full Linux acceptance
is pending. Windows support is experimental. Use trusted local directories.
See [platform and test coverage](#platform-and-test-coverage) for limitations.

## Quick start

Choose a trusted local directory for the database, outside the tree being scanned.
The example uses the included tests as a small input tree. Use `python` on Windows.

```sh
python3 -B scanner.py scan tests --db demo.sqlite3 --exclude cache,tmp
python3 -B scanner.py report --db demo.sqlite3 --format json
python3 -B scanner.py duplicates --db demo.sqlite3
```

Replace `tests` with the directory to inspect. Use a dedicated, new database
filename. Keep the executable, database, journals and redirected output outside the
input tree. Do not put the database on a network drive, in a cloud sync folder or
in a directory writable by other users. Restrict access to reports and state.
They contain file names, metadata and checksums. The default database name is
`scanner.sqlite3` in the current directory.

- `scan` publishes a new result for one absolute root and prints its summary.
  Directory exclusions are exact names at any depth. Use `--exclude-ext .tmp,.bak`
  for case-sensitive file suffixes. Use `--batch-size 1` through `8` to cap the
  candidates per batch. The representative occupies another slot.
- `report` adds files, inventory entries and confirmed groups. `duplicates`
  includes the groups and summary. Both read a single SQLite snapshot with no
  access to the original files. When several roots have results, append
  `--root "/exact/absolute/path"` using the value printed by scan.
- Output is JSON. Diagnostics go to standard error. Exit 0 means success,
  1 an operational failure, 2 invalid options, selection or unavailable
  publication, and 3 a published scan with incomplete coverage. A successful
  query of a partial result exits 0. Check `complete` and `issues` every time.
  On lost output, query the database before retrying. Each new publication,
  including a partial one, supersedes the earlier result for that root.

## Reading the result

Each scan computes fresh SHA-256 digests for eligible regular files, including
singletons and empty files. Size and digest select candidates. Exact comparison
determines membership. Each member is one physical file with one or more paths.
A reference belongs to a single run. An observation can be retried once.
A failed representative causes regrouping of the affected key. Symlinks and
special objects are skipped. The scanner never removes or replaces duplicates.

`totals.paths` counts paths of usable observations. `logical_bytes` counts each
physical file once. `hashes` counts current digests and `hash_attempts` includes
failed attempts. Byte counters track data returned to the scanner, independent
of disk caching. A group of three four-byte files has eight redundant logical
bytes. Actual savings depend on storage layout. Zero-length copies form groups
with zero redundant bytes. Partial results provide verified counts only.

`started_ns`, `finished_ns` and `observed_ns` are Unix wall-clock nanoseconds.
The scan interval ends before publication. Files can change between checks.
Avoid hostile or changing trees, mount aliases and simultaneous writers.
These reports cannot establish that the current originals are safe to remove.
Memory scales with inventory and output size. SQLite uses write-ahead logging
and stores the latest publication per root. There is no migration or history UI.

Run the included tests on synthetic data with `python3 -B -m unittest discover -s tests -v`
or `python3 -B -m pytest -q` where installed. Review any skips.

## Independent file tools

These read-only components run separately from the same directory. Use Python
3.11 or newer. The standard library is sufficient. On Windows, replace
`python3` with `py -3` or `python`. Use a private, trusted local directory.
Keep the three modules together. Both new tools share the access primitives
in `fileprobe.py`. Neither tool consumes the output of the other.

| Module | Public operation | Result |
|---|---|---|
| FileInventory | `fileinventory.discover(root, exclude=())` | Paths, physical file identities and logical bytes |
| BatchCompare | `batchcompare.compare(representative, candidates)` | An exact comparison result for each supplied path |
| FileProbe | `fileprobe.observe(path)` | SHA-256 for one checked observation |

Use the commands below from the extracted directory. They read the included
files and print JSON to standard output. Exit 0 means the operation completed,
3 means it was incomplete or unavailable and 2 means invalid arguments.
The output contains paths. Keep it private as appropriate. These tools do not
publish an inventory, classify duplicate groups or modify user files.

## FileInventory

```sh
python3 -B fileinventory.py tests --exclude cache,tmp
```

The inventory is metadata-only. It enumerates each directory iteratively,
then rechecks files and directories. Paths are relative to the supplied root.
The root itself appears as `.` only to report a problem. The filter matches
whole, case-sensitive directory names at any depth. Excluded directories
remain visible but their descendants are outside the scope. Links and special
files are skipped. A lost or unreadable branch sets `complete` to false.
An unavailable root has `root_ok` false. Never use that outcome to replace a
previous inventory with an empty one.

Each accepted device and inode pair contributes one size to `logical_bytes`.
Several hard links give one identity with several sorted paths. Two independent
files containing identical bytes still have separate identities. Counts are
logical sizes, independent of compression and sharing on disk. A replacement
confirmed by an additional lookup can appear under its new identity with a
`replacement_rechecked` incident. Inspect all incidents before using a partial
result. Metadata checks describe observations during the run, never an atomic
snapshot. The inventory stores all paths and identities in memory.

## BatchCompare

```sh
python3 -B batchcompare.py fileprobe.py fileinventory.py batchcompare.py --batch-size 8
```

Pass one representative and an ordered sequence of candidate paths. An
`EQUAL` pair requires two distinct physical files, matching lengths, every
byte equal, confirmed end of both streams and successful exit checks.
`DIFFERENT` allows an early mismatch. It is a complete result, so differing
files alone do not cause exit 3. `UNVERIFIABLE` means that no pairwise
conclusion is available. The same file passed as both endpoints is also
unverifiable as an independent copy. Callers must preselect one candidate
per physical identity if they intend to count copies.

The API also accepts `expected`, a sequence of `fileprobe.Stamp` values
ordered as the representative first and then one per candidate. Omitting it
starts a fresh comparison. A failure confined to one candidate leaves the
others available. Loss of the representative or an uncertain batch failure
withdraws every result of the call, including earlier differences. The
caller must decide how to recover and rebuild any affected group.

The representative is read once per batch in ascending order. Up to eight
candidates share a block. The default block is 64 KiB below 4 MiB and 256 KiB
otherwise. Override it with `--block-size` in bytes. At descriptor exhaustion
while opening candidates, an unopened batch can be split before reading.
The requested batch size remains in the output. `batches` counts completed
batches. `bytes_read` includes the representative and any data returned by
end probes. It describes logical work, independent of physical I/O or time.
Memory holds a bounded number of blocks and one result per input. The open
file budget also needs room for directories used in path validation.

## Platform and test coverage

On Linux, file access uses descriptor-relative directory walks. On Windows
the path checks are intended for trusted local experiments. Reparse points
including some synced directories may be excluded. These development tools
are unsuitable for hostile trees, destructive decisions or snapshot guarantees.
The Windows checks omit inode change time. Linux acceptance remains pending.

Run all independent tests with `python3 -B -m unittest discover -s tests -v`.
The tests also support `python3 -m pytest -q` if installed. Symlinks, hard
links and named pipes require platform support. Inspect skipped tests.

## FileProbe

A standalone, read-only Python component for checking and hashing explicitly named local regular files. Requires Python 3.11 or newer and the standard library. The primary target is Linux. The Windows path is experimental and requires a trusted local directory. This is a development build.

### Run

From the extracted folder, supply one or more files. For example, to inspect this README and the module itself, run

```sh
python3 -B fileprobe.py --policy end README.md fileprobe.py
```

On Windows use `python` or `py -3` in place of `python3`. Use `--` before names beginning with a hyphen. The output is one JSON document. The exit code is 0 for all observations accepted, 3 if any file was rejected or unavailable and 2 for invalid command line arguments. Output includes the supplied file names. Keep it private where appropriate.

To call the module from Python, use

```python
from fileprobe import observe

result = observe("README.md", policy="end", block_size=262144)
if result.status == "ok":
    print(result.digest)
else:
    print(result.status, result.reason)
```

### Interpretation

- `ok` gives the SHA-256 digest of the bytes read when the checks succeeded. A writer can make those bytes stale during or after the operation. The result establishes neither an immutable snapshot nor exact equality between two current files. Never use it alone to delete, overwrite or merge files.
- `changed` indicates an inconsistent observation, `skipped` an excluded object or path, and `error` a failure such as denied access. These outcomes carry a null digest. A new call is a new observation. There is no automatic retry.
- The initial path and opened file must agree on identity, size and modification time. On Linux the stamp also includes the inode change time in nanoseconds. Windows deliberately omits this field. The reader fills short reads, limits work to the original size plus a one-byte end probe, checks the open file and looks up the path again before returning a digest. A failed read can stop before the last path check.
- `--policy end` is the provisional baseline. `midpoint` adds a check after the first complete block at or beyond halfway if data remains. `block` checks each complete block. The final block is checked once, after the end probe. The block size is 256 KiB by default and may range from 1 byte to 16 MiB.
- `checks` counts checks of the open file after the initial descriptor check. It excludes path lookups. `bytes_read` includes a byte returned by the end probe. `elapsed_ns` is elapsed time inside the call. These are logical counts and elapsed time, not physical disk traffic.
- Memory for file contents is proportional to the block size. The command keeps one small result per input. The output is an observation per supplied path, even if several paths point to one physical file.

### Boundaries

Prefer absolute paths on a local disk. Parent traversal with `..`, symbolic links and special files are excluded. Some exclusions are reported as operating system errors. The Linux code walks directories by descriptor without following links. Windows rejects reparse points, alternate data streams and network paths, and cannot secure a concurrently changing directory tree. Some cloud-synced folders may be skipped. Use a private, trusted directory and ordinary privileges.

The component has no tree traversal, managed root, identity consolidation, database, duplicate grouping or reporting service. Its API is provisional. Independent tests use private temporary data and can be run from this directory with

```sh
python3 -B -m unittest discover -s tests -v
```

Inspect any skips before drawing conclusions about platform coverage. Test execution is separate from using the component.
