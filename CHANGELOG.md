# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
