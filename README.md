# mcp-files-analyst

A read-only, sandboxed, MCP-style file analysis library for Python 3.11+.
Zero dependencies — only the standard library.

Point a `FileAnalyst` at one root directory and it can scan that tree,
introspect text / CSV / JSON files, find duplicate files, and compute
streaming statistics for large files. It can never write, delete, rename,
or execute anything, and it can never read outside its sandbox root.
An MCP-style tool catalogue (`list_tools()`) and dispatcher
(`call_tool(name, args)`) expose the same operations with JSON-Schema
input descriptions, so the library drops cleanly into an MCP server or
any agent tool loop without an SDK dependency.

## Features

- **Sandboxed directory scan** — recursive listing with size, extension,
  modification time (UTC ISO-8601), and depth; optional `max_depth` and
  `max_files` limits; symlink escapes are skipped and reported.
- **Text introspection** — encoding detection (UTF-8, UTF-8-SIG, UTF-16
  BOM, GB18030 fallback, binary detection), line count, and first/last
  line previews.
- **CSV introspection** — delimiter sniffing, column names, row count,
  per-column type inference (integer / float / boolean / string / empty),
  null counts, unique counts, and min/max/mean for numeric columns.
- **JSON introspection** — top-level type and keys, element types for
  arrays, key paths such as `items[].meta.ok`, maximum nesting depth,
  and object/array/scalar counts.
- **Duplicate detection** — files are grouped by size first, then hashed
  with chunked SHA-256; reports duplicate groups and reclaimable bytes.
  Same-size files with different content are never grouped.
- **Streaming statistics** — byte count, line count, and top word
  frequencies computed in 64 KiB chunks with an incremental decoder;
  the file is never loaded whole, and words split across chunk
  boundaries are handled correctly.
- **MCP-style tool interface** — `list_tools()` returns
  name/description/inputSchema entries; `call_tool()` dispatches with
  strict argument checking and raises `UnknownToolError` for
  unregistered tools.

## Installation

```bash
pip install .
```

Or run straight from a checkout without installing:

```bash
PYTHONPATH=src python examples/demo.py
```

Requires Python 3.11 or newer. There are no runtime dependencies.

## Quick Start

```python
from mcp_files_analyst import FileAnalyst, call_tool, list_tools

analyst = FileAnalyst("/path/to/workspace")  # the sandbox root

# Direct API
scan = analyst.scan_directory(max_depth=3)
print(scan["file_count"], scan["total_size_bytes"])

csv_info = analyst.inspect_csv("data/people.csv")
print(csv_info["column_stats"]["age"])  # type, nulls, min/max/mean

dupes = analyst.find_duplicates()
print(dupes["total_reclaimable_bytes"])

# MCP-style dispatch (same operations, JSON-Schema-described)
for tool in list_tools():
    print(tool["name"], tool["inputSchema"]["required"])

stats = call_tool(analyst, "stream_stats", {"path": "logs/app.log", "top_n": 5})
print(stats["top_words"])
```

Every path is interpreted relative to the sandbox root (absolute paths
inside the root are also accepted). Anything that would escape the root
raises `SandboxViolationError` — see the security model below.

## Example Output

Real output of `PYTHONPATH=src python examples/demo.py`, which builds a
small sample tree in a temporary directory and runs every tool:

```text
== Tools ==
- scan_directory: Recursively list files under a sandboxed directory with size, extension, and modification time. Supports depth and file-count limits.
- inspect_text: Inspect a text file: detected encoding, line count, and first/last line previews.
- inspect_csv: Inspect a CSV file: column names, row count, per-column type inference, null counts, and min/max/mean for numeric columns.
- inspect_json: Inspect a JSON file: top-level structure, key paths, and maximum nesting depth.
- find_duplicates: Find duplicate files by size grouping then SHA-256 hashing; reports duplicate groups and reclaimable bytes.
- stream_stats: Stream a file in chunks to count bytes and lines and compute top word frequencies without loading it whole.

== scan_directory ==
config.json  101 bytes  ext=.json
copy_of_notes.txt  49 bytes  ext=.txt
notes.txt  49 bytes  ext=.txt
people.csv  50 bytes  ext=.csv
file_count=4 total_size_bytes=249

== inspect_text notes.txt ==
encoding=utf-8 line_count=4
first_lines=['alpha beta gamma', 'alpha beta']
last_lines=['alpha', 'last line here']

== inspect_csv people.csv ==
columns=['name', 'age', 'score'] row_count=3
name: {'type': 'string', 'null_count': 0, 'non_null_count': 3, 'unique_count': 3}
age: {'type': 'integer', 'null_count': 1, 'non_null_count': 2, 'unique_count': 2, 'min': 25, 'max': 30, 'mean': 27.5}
score: {'type': 'float', 'null_count': 0, 'non_null_count': 3, 'unique_count': 3, 'min': 7.0, 'max': 9.5, 'mean': 8.333333333333334}

== inspect_json config.json ==
top_level_type=object
top_level_keys=['service', 'tags']
max_depth=2
key_paths=['service', 'service.name', 'service.retries', 'tags']

== find_duplicates ==
group_count=1 total_reclaimable_bytes=49
['copy_of_notes.txt', 'notes.txt'] size=49 reclaimable=49

== stream_stats notes.txt ==
byte_count=49 line_count=4 word_count=9
top_words=[{'word': 'alpha', 'count': 3}, {'word': 'beta', 'count': 2}, {'word': 'gamma', 'count': 1}]
```

## Tools

| Tool | Required args | Optional args | Returns |
| --- | --- | --- | --- |
| `scan_directory` | — | `path`, `max_depth`, `max_files`, `include_hidden` | File list (path, size, extension, modified time, depth), totals, skipped escapes |
| `inspect_text` | `path` | `preview_lines` | Encoding, binary flag, line count, first/last lines |
| `inspect_csv` | `path` | `delimiter` | Columns, row count, per-column type/nulls and numeric min/max/mean |
| `inspect_json` | `path` | `max_key_paths` | Top-level structure, key paths, max depth, node counts |
| `find_duplicates` | — | `path`, `min_size_bytes` | Duplicate groups (SHA-256, files, reclaimable bytes) and totals |
| `stream_stats` | `path` | `top_n` | Byte/line/word counts and top word frequencies |

All results are plain JSON-serializable dicts. `call_tool` rejects
missing required arguments and unexpected arguments with
`InvalidArgumentError`, and unknown tool names with `UnknownToolError`.

## Security Model

- **One sandbox root.** `FileAnalyst(root)` resolves the root once.
  Every operation resolves its path argument the same way: relative
  paths are joined onto the root, then `Path.resolve()` collapses
  `.`/`..` and follows symlinks, and the result must be the root itself
  or inside it (`Path.is_relative_to`).
- **Traversal is blocked.** `../` escapes, absolute paths outside the
  root, symlinked files pointing outside, and symlinked directories
  pointing outside all raise `SandboxViolationError`. During a scan,
  escaping symlinks are skipped and listed in `skipped_escapes` instead
  of being followed.
- **Read-only by construction.** The library exposes no write, delete,
  rename, or execute operation. Files are opened only in read modes.
- **Bounded work.** Scans accept depth and file-count limits; hashing
  and streaming statistics read in 64 KiB chunks, so large files are
  never loaded into memory whole.

The sandbox guards against path-based escapes from the API surface. It
is not a substitute for OS-level isolation if untrusted code runs in
the same process.

## Testing

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

The suite (32 tests, `unittest` + `tempfile` fixtures) covers:

- sandbox escapes: `../` traversal (direct and nested), absolute paths
  outside the root, symlinked file and directory escapes, plus
  inside-root absolute paths and internal symlinks that must keep working;
- directory scans: metadata, empty directories, depth and file-count limits;
- CSV statistics: type inference, null counting, numeric min/max/mean;
- JSON introspection: object and array top levels, key paths, depth,
  invalid JSON;
- duplicate detection: true duplicates, same-size-different-content
  files, and the no-duplicates and empty-directory cases;
- streaming statistics: counts, top words, empty files, and a
  multi-chunk repeated-content file;
- the tool interface: catalogue shape, dispatch, unknown-tool,
  missing-argument, and unexpected-argument errors, and sandbox
  violations propagating through `call_tool`.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Di Shao.
