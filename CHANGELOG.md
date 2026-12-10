# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-10

### Added

- `inspect_log`: DEBUG/INFO/WARN/ERROR/FATAL level counts (with
  `WARNING` → `WARN` and `CRITICAL` → `FATAL` aliases), error lines
  with 1-based line numbers (capped, with true totals), ISO-like
  timestamp time-range detection, and an `is_log` heuristic.
- `inspect_markdown`: heading outline (ATX and Setext, fence-aware)
  with per-level counts, link and image extraction with external
  (http/https) counts, fenced code-block language counter, and
  word/character/line counts.
- `inspect_jsonl`: per-line JSON parsing with a bad-line report
  (line number + short error), blank-line counts, sorted top-level
  key frequency across dict records, and record type counts.
- `sniff_file_type`: magic-byte detection for PNG/JPEG/GIF/PDF/ZIP/
  gzip/SQLite/ELF/BMP/WebP/WAV/MP3/TAR (`ustar` at offset 257) and
  more, with an extension-mismatch flag (ZIP-family extensions such
  as `docx`/`jar`/`epub` count as `zip`) and a magic hex prefix.
- `search_content`: grep-like literal/regex search over sandboxed
  files with case-insensitivity, context lines, match caps and a
  truncation flag; binary files are skipped and invalid regexes
  raise `InvalidArgumentError`.
- `find_near_duplicates`: word-shingle Jaccard near-duplicate pairs,
  with the pure helpers `word_shingles` and `jaccard_similarity`
  exported from the package; short and empty documents handled
  sanely, candidates generated via a shingle inverted index.
- `snapshot_directory` / `diff_snapshots`: per-file size + SHA-256
  snapshots with a deterministic `snapshot_id`, and diffs reporting
  added/removed/changed/moved (deterministic same-hash pairing) and
  unchanged counts; diffs accept plain dicts.
- `compare_csv_schema`: added/removed/common columns, retyped
  columns (`{column, type_a, type_b}`), row counts, and
  `identical_schema`, reusing `inspect_csv` type inference.
- `audit_report` (+ `audit_report_markdown` / `audit_report_json`
  string renderers): counts by extension and detected type, largest
  files, empty-file count, exact-duplicate summary, and sniff
  mismatches; exposed as a tool with `format` summary/markdown/json.
  Rendering returns strings only — the read-only guarantee is
  unchanged and no write/delete/execute capability exists.
- New pure-helper modules `sniff.py` (magic signatures, extension
  claims) and `textkit.py` (shingles, log/Markdown/JSONL parsing,
  search, snapshot diffing, schema comparison, audit rendering).
- All nine features registered as MCP-style tools with JSON-Schema
  inputs and strict argument checking (16 tools total).
- Deterministic seeded benchmark (`benchmarks/bench.py`, 2,021-file
  tree), expanded demo (`examples/demo.py`), `llms.txt`, and
  `ci/tests.yml` (tests + demo + benchmark).
- Test suite grown from 32 to 159 tests, including randomized
  brute-force reference tests for shingle Jaccard, snapshot diffing
  over randomly mutated trees, and content search.

### Changed

- Version bumped to 2.0.0 (`pyproject.toml` and `__version__`).
- Core source grown from ~870 to 2,789 lines; the original public API
  and behaviour are preserved (the tool catalogue keeps the original
  six tools first, in order).

## [0.1.0] - 2026-12-08

### Added

- `FileAnalyst` with a strict path sandbox: relative paths are joined onto
  the root, `..` traversals, absolute paths outside the root, and symlink
  escapes (file and directory) are rejected with `SandboxViolationError`.
- `scan_directory`: recursive listing with size, extension, modification
  time, and depth, plus `max_depth` / `max_files` limits and reporting of
  skipped symlink escapes.
- `inspect_text`: encoding detection (UTF-8, UTF-8-SIG, UTF-16 BOM, GB18030
  fallback, binary detection), line count, and first/last line previews.
- `inspect_csv`: delimiter sniffing, column names, row count, per-column
  type inference (integer / float / boolean / string / empty), null counts,
  and min/max/mean for numeric columns.
- `inspect_json`: top-level type and keys, element types for arrays, key
  paths (including `items[].id` style paths), maximum nesting depth, and
  object/array/scalar counts.
- `find_duplicates`: size grouping followed by chunked SHA-256 hashing,
  reporting duplicate groups and reclaimable bytes.
- `stream_stats`: chunked streaming (64 KiB) byte/line counts and top word
  frequencies with incremental decoding and chunk-boundary-safe tokens;
  the file is never loaded whole.
- MCP-style tool interface: `list_tools()` returning name/description/
  inputSchema entries and `call_tool(name, args)` dispatch with strict
  argument checking and `UnknownToolError` for unregistered tools.
- `unittest` test suite covering sandbox escapes, duplicate detection,
  CSV/JSON statistics, empty directories, streaming statistics, and tool
  dispatch; runnable example in `examples/demo.py`.
