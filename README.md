# mcp-files-analyst

**Read-only, sandboxed file-analysis tools for MCP servers and agent
tool loops — scan, inspect, search, dedupe, snapshot, and audit files
inside one root directory, with zero dependencies and no way to write,
delete, or execute anything.**

Point a `FileAnalyst` at one root directory and it can scan that tree,
introspect text / CSV / JSON / log / Markdown / JSONL files, sniff real
file types from magic bytes, grep content, find exact and near
duplicates, snapshot the tree and diff snapshots, detect CSV schema
drift, produce audit reports, and compute streaming statistics for
large files. It can never write, delete, rename, or execute anything,
and it can never read outside its sandbox root. An MCP-style tool
catalogue (`list_tools()`) and dispatcher (`call_tool(name, args)`)
expose all 16 operations with JSON-Schema input descriptions, so the
library drops cleanly into an MCP server or any agent tool loop
without an SDK dependency.

## Quickstart (3 steps)

1. Install (Python 3.11+, no runtime dependencies):

   ```bash
   pip install .
   ```

   Or run straight from a checkout: `PYTHONPATH=src python examples/demo.py`

2. Create a sandbox and call tools:

   ```python
   from mcp_files_analyst import FileAnalyst, call_tool, list_tools

   analyst = FileAnalyst("/path/to/workspace")  # the sandbox root
   audit = call_tool(analyst, "audit_report", {"largest_n": 5})
   print(audit["file_count"], audit["sniff_mismatch_count"])
   ```

3. Wire the catalogue into your MCP server or agent loop:
   `list_tools()` returns 16 tools, each with `name`, `description`,
   and a JSON-Schema `inputSchema`; `call_tool(analyst, name, args)`
   dispatches with strict argument checking. Every result is a plain
   JSON-serializable dict (audit markdown/json renderings arrive as
   strings inside the result dict — nothing is ever written to disk).

## Features

| Tool | Required args | Optional args | Returns |
| --- | --- | --- | --- |
| `scan_directory` | — | `path`, `max_depth`, `max_files`, `include_hidden` | File list (path, size, extension, modified time, depth), totals, skipped escapes |
| `inspect_text` | `path` | `preview_lines` | Encoding, binary flag, line count, first/last lines |
| `inspect_csv` | `path` | `delimiter` | Columns, row count, per-column type/nulls and numeric min/max/mean |
| `inspect_json` | `path` | `max_key_paths` | Top-level structure, key paths, max depth, node counts |
| `find_duplicates` | — | `path`, `min_size_bytes` | Duplicate groups (SHA-256, files, reclaimable bytes) and totals |
| `stream_stats` | `path` | `top_n` | Byte/line/word counts and top word frequencies, streamed in 64 KiB chunks |
| `inspect_log` | `path` | `max_error_lines` | DEBUG/INFO/WARN/ERROR/FATAL counts, error lines with line numbers, ISO time range, `is_log` heuristic |
| `inspect_markdown` | `path` | — | Heading outline + per-level counts, links/images with external counts, fenced code languages, word/char/line counts |
| `inspect_jsonl` | `path` | `max_bad_lines` | Record/blank/bad-line counts, bad-line report, sorted key frequency, record type counts |
| `sniff_file_type` | `path` | — | Magic-byte detected type vs extension claim, mismatch flag, magic hex prefix |
| `search_content` | `pattern` | `path`, `regex`, `ignore_case`, `context_lines`, `max_matches` | Grep-like matches (path, line number, line, context), totals, truncation flag; binaries skipped |
| `find_near_duplicates` | — | `path`, `threshold`, `shingle_size` | Word-shingle Jaccard pairs at/above threshold |
| `snapshot_directory` | — | `path` | Per-file `{size_bytes, sha256}` map plus a deterministic `snapshot_id` |
| `diff_snapshots` | `old`, `new` | — | Added / removed / changed / moved (same SHA-256, new path) / unchanged count |
| `compare_csv_schema` | `path_a`, `path_b` | — | Added/removed/common columns, retyped columns, row counts, `identical_schema` |
| `audit_report` | — | `path`, `largest_n`, `format` (`summary`/`markdown`/`json`) | Counts by extension and detected type, largest files, empty files, duplicate summary, extension mismatches |

The same operations are available as direct `FileAnalyst` methods
(`analyst.inspect_log(...)`, `analyst.audit_report_markdown(...)`,
`analyst.audit_report_json(...)`, and so on). The pure helpers
`word_shingles(text, k)` and `jaccard_similarity(a, b)` are exported
from the package for reuse and independent verification.

### v2 highlights

- **Log inspection** — level tokens matched on word boundaries
  (`WARNING` → `WARN`, `CRITICAL` → `FATAL`), error lines capped with
  true totals, earliest/latest valid ISO-like timestamps
  (`YYYY-MM-DD[ T]HH:MM:SS` or date-only).
- **Markdown inspection** — ATX and Setext headings outside fenced
  code, `[text](url)` / `![alt](url)` extraction with external
  (http/https) counts, fence language counter.
- **JSONL inspection** — per-line parsing that reports bad lines with
  line numbers instead of aborting, blank-line counts, sorted
  top-level key frequency across dict records.
- **Magic-byte sniffing** — PNG/JPEG/GIF/PDF/ZIP/gzip/SQLite/ELF/BMP/
  WebP/WAV/MP3/TAR (`ustar` at offset 257) and more; ZIP-family
  extensions (`docx`, `jar`, `epub`, ...) correctly count as `zip`;
  text/unknown fallbacks handled gracefully.
- **Content search** — literal or regex, optional case-insensitivity,
  context lines that never cross file boundaries, match caps with a
  `truncated` flag; invalid regex raises `InvalidArgumentError`.
- **Near duplicates** — word-shingle Jaccard similarity with an
  inverted-index candidate generator whose results match a brute-force
  all-pairs scan; short documents form a single whole-document
  shingle, empty documents pair only at `threshold == 0`.
- **Snapshots and diffs** — deterministic `snapshot_id` (SHA-256 of
  the canonical file map); moved files are paired by identical
  SHA-256 with sorted, deterministic pairing; `diff_snapshots`
  accepts plain dicts of the snapshot shape.
- **CSV schema drift** — reuses `inspect_csv` type inference to flag
  columns whose inferred type changed between two files.
- **Audit reports** — one call combines scan + sniffing + duplicate
  detection; `format="markdown"` / `"json"` return rendered strings.
  Export means returning data, never writing files.

## Example Output

Real output of `PYTHONPATH=src python examples/demo.py`, which builds
a sample tree (log file, Markdown guide, JSONL with a bad line, a
mislabeled PNG-bytes file, a near-duplicate pair, a CSV pair with
schema drift) in a temporary directory and runs the tools:

```text
== Tools ==
scan_directory, inspect_text, inspect_csv, inspect_json, find_duplicates, stream_stats, inspect_log, inspect_markdown, inspect_jsonl, sniff_file_type, search_content, find_near_duplicates, snapshot_directory, diff_snapshots, compare_csv_schema, audit_report

== scan_directory ==
app.log  256 bytes  ext=.log
config.json  101 bytes  ext=.json
copy_of_notes.txt  49 bytes  ext=.txt
draft_a.txt  64 bytes  ext=.txt
draft_b.txt  65 bytes  ext=.txt
empty.txt  0 bytes  ext=.txt
events.jsonl  116 bytes  ext=.jsonl
guide.md  220 bytes  ext=.md
notes.txt  49 bytes  ext=.txt
people.csv  50 bytes  ext=.csv
people_v2.csv  80 bytes  ext=.csv
photo.txt  40 bytes  ext=.txt
file_count=12 total_size_bytes=1090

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

== inspect_log app.log ==
is_log=True line_count=6
level_counts={'DEBUG': 1, 'INFO': 2, 'WARN': 1, 'ERROR': 1, 'FATAL': 1}
time_range=2026-12-10 08:00:01 .. 2026-12-10 08:00:06 (6 timestamps)
line 4 [ERROR] 2026-12-10 08:00:04 ERROR database unreachable
line 6 [FATAL] 2026-12-10 08:00:06 CRITICAL giving up

== inspect_markdown guide.md ==
h1 line 1: Demo Guide
h2 line 5: Setup
links=2 external=1 images=1 code_blocks=2 languages={'bash': 1, 'python': 1}
word_count=31 line_count=15

== inspect_jsonl events.jsonl ==
records=3 blank=1 bad=1
key_frequency={'id': 3, 'kind': 3, 'user': 1}
bad line 3: Expecting property name enclosed in double quotes: line 1 column 2 (char 1)

== sniff_file_type photo.txt ==
detected=png expected=text mismatch=True
magic_hex=89504e470d0a1a0a0000000000000000

== search_content 'alpha' ==
total_matches=7 files_searched=11 skipped_binary=1
config.json:7:     "alpha",
copy_of_notes.txt:1: alpha beta gamma
copy_of_notes.txt:2: alpha beta
copy_of_notes.txt:3: alpha
notes.txt:1: alpha beta gamma
notes.txt:2: alpha beta
notes.txt:3: alpha

== find_near_duplicates ==
pair_count=2
copy_of_notes.txt ~ notes.txt similarity=1.000
draft_a.txt ~ draft_b.txt similarity=0.692

== find_duplicates ==
group_count=1 total_reclaimable_bytes=49
['copy_of_notes.txt', 'notes.txt'] size=49 reclaimable=49

== snapshot + diff ==
snapshot_id=98c6e2d34ce6... files=12
added=[] removed=[] changed=['notes.txt'] moved=[('draft_b.txt', 'draft_final.txt')] unchanged=10

== compare_csv_schema people.csv -> people_v2.csv ==
added=['email'] removed=[] common=['name', 'age', 'score']
retyped=[{'column': 'score', 'type_a': 'float', 'type_b': 'string'}]
rows 3 -> 2 identical_schema=False

== audit_report ==
files=12 bytes=1092 empty=1 mismatches=1
by_extension={'.txt': 6, '.csv': 2, '.json': 1, '.jsonl': 1, '.log': 1, '.md': 1}
by_type={'text': 10, 'empty': 1, 'png': 1}
largest: app.log 256 bytes
largest: guide.md 220 bytes
largest: events.jsonl 116 bytes
mismatch: photo.txt detected=png expected=text

== stream_stats notes.txt ==
byte_count=51 line_count=4 word_count=9
top_words=[{'word': 'alpha', 'count': 3}, {'word': 'beta', 'count': 2}, {'word': 'edited', 'count': 1}]
```

## Benchmarks

Seeded workload: 2,021 files (20 directories × 100 text files, 10
planted exact duplicates, 20 planted near-duplicate pairs, one
4,000,000-byte file for streaming). Reproduce with
`PYTHONPATH=src python benchmarks/bench.py`. Wall-clock numbers below
are 本机实测 2026-12-10 (measured on the development machine; the
workload is deterministic, timings vary by hardware):

| Operation | Time (ms) | Result |
| --- | ---: | --- |
| `scan_directory` | 197.9 | 2,021 files, 4,717,793 bytes |
| `find_duplicates` | 356.5 | 10 groups, 3,925 reclaimable bytes |
| `find_near_duplicates` (threshold 0.8) | 1,399.1 | 21 pairs |
| `search_content` (`needle-token`) | 707.7 | 81 matches across 2,021 files |
| `snapshot_directory` + `diff_snapshots` | 742.1 | 1 added, 1 removed, 1 changed, 1 moved |
| `audit_report` | 853.1 | 2,021 files, 9 duplicate groups, 0 mismatches |
| `stream_stats` (4 MB file) | 549.7 | 100,000 lines, 700,000 words |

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
  of being followed. Every v2 method (log/Markdown/JSONL inspection,
  sniffing, search, near-duplicates, snapshots, CSV comparison,
  audit) goes through the same resolution path.
- **Read-only by construction.** The library exposes no write, delete,
  rename, or execute operation. Files are opened only in read modes.
  Audit "export" renders Markdown/JSON strings and returns them;
  nothing is written.
- **Bounded work.** Scans accept depth and file-count limits; hashing
  and streaming statistics read in 64 KiB chunks, so large files are
  never loaded into memory whole; searches cap returned matches and
  report truncation.

The sandbox guards against path-based escapes from the API surface. It
is not a substitute for OS-level isolation if untrusted code runs in
the same process.

## Differentiation

The MCP ecosystem is a red ocean: the GitHub `mcp-server` topic held
53,703 repositories and the largest MCP-adjacent project (n8n) had
213,610 stars when measured via the GitHub API on 2026-12-10. Most
file-oriented MCP servers are general-purpose filesystem servers —
for example the official reference filesystem MCP server and its many
forks — which offer read *and write* tools (create, edit, move,
delete) and typically require an MCP SDK / Node runtime. General
command-line file tools (`file`, `ripgrep`, `du`, `sha256sum`) are
powerful but are external binaries an agent must shell out to, with no
sandbox boundary and no structured JSON output.

mcp-files-analyst differentiates on the safety axis:

- **Read-only by construction** — there is no write/delete/execute
  code path to misuse, prompt-inject, or misconfigure; a compromised
  or confused agent loop physically cannot damage the tree.
- **Sandboxed** — one root, symlink-aware resolution on every call,
  escapes rejected and reported.
- **Zero dependencies** — pure Python 3.11+ standard library; no SDK,
  no binaries, nothing to install or audit beyond this package.
- **Analysis, not just access** — logs, Markdown, JSONL, magic-byte
  sniffing, near-duplicate Jaccard, snapshot diffs, CSV schema drift,
  and one-call audit reports go beyond plain read/list operations.

If you need an agent to *modify* files, use a general filesystem MCP
server instead; this library is for the many agent workflows that only
need to *understand* files safely.

## FAQ

**Can it modify files if an agent asks nicely?** No. There is no
write, delete, rename, or execute operation in the API or the tool
catalogue, and unknown tool names raise `UnknownToolError`. Report
renderers return strings.

**What happens on a path outside the root?** `SandboxViolationError`
is raised before any file access. Scans skip escaping symlinks and
list them in `skipped_escapes`.

**Does it need an MCP SDK or a running server?** No. `list_tools()`
and `call_tool()` mirror the MCP tool shape (name / description /
JSON-Schema `inputSchema`) in plain Python dicts; embed them in any
MCP server or agent loop.

**How are near duplicates computed?** Each text file becomes a set of
lower-cased word shingles (`word_shingles(text, k)`); pairs are scored
with Jaccard similarity (`jaccard_similarity`). Documents shorter than
`k` words form one whole-document shingle; empty documents have no
shingles. Candidate pairs come from a shingle inverted index, and the
test suite verifies the results against brute-force all-pairs scans
on randomized corpora.

**Can I diff snapshots I stored earlier?** Yes — `diff_snapshots`
accepts any plain dicts with a `files` mapping of
`{size_bytes, sha256}` entries, e.g. JSON you persisted from a
previous `snapshot_directory` call. Moved files (same SHA-256 at a new
path) are paired deterministically.

**What does sniffing do with an unknown extension?** It still reports
the detected magic type; with no extension claim to check against,
`mismatch` is `False`. Empty files report `detected_type="empty"` and
never count as mismatches.

**Are results JSON-serializable?** Yes — every tool returns plain
dicts/lists/strings/numbers, ready for `json.dumps`.

## Testing

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

The suite (159 tests, `unittest` + `tempfile` fixtures) covers:

- sandbox escapes: `../` traversal (direct and nested), absolute paths
  outside the root, symlinked file and directory escapes, plus
  inside-root absolute paths and internal symlinks that must keep
  working — for the original tools and every v2 method;
- directory scans, CSV statistics, JSON introspection, duplicate
  detection, and streaming statistics (original v0.1.0 coverage);
- log level counting with aliases, error-line caps, timestamp ranges
  (including invalid timestamps), and the `is_log` heuristic;
- Markdown outlines (ATX/Setext, fence-aware), link/image extraction,
  and code-fence languages;
- JSONL bad-line reporting, blank lines, key frequency, and record
  type counts;
- magic-byte sniffing for every signature family, ZIP-family
  extensions, and mismatch cases such as PNG bytes in a `.txt` file;
- content search (literal, regex, case-insensitive, context, caps)
  and near-duplicate detection;
- snapshots, deterministic move pairing, CSV schema drift including
  retyped columns, and audit reports in all three formats;
- the tool interface: catalogue shape, dispatch for every tool,
  unknown-tool / missing-argument / unexpected-argument errors, and
  sandbox violations propagating through `call_tool`;
- **randomized brute-force reference tests**: shingle Jaccard vs an
  independent set-based reference on random texts, snapshot diff vs a
  naive reference over randomly mutated trees (add/remove/modify/move
  operations), and search matches vs a naive line scan on random
  corpora (literal + regex + ignore-case).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Di Shao.
