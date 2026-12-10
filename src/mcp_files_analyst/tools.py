"""MCP-style tool registry and dispatcher.

This module mirrors the shape of the Model Context Protocol tool
interface — a list of tools, each with ``name``, ``description`` and a
JSON-Schema ``inputSchema``, plus a ``call_tool(name, args)`` dispatch
function — without depending on any MCP SDK. Every tool is read-only
and confined to the analyst's sandbox root. Report-style tools
(``audit_report`` with ``format`` markdown/json) return rendered
strings inside the result dict; they never write files.
"""

from __future__ import annotations

from typing import Any

from .analyst import FileAnalyst
from .errors import InvalidArgumentError, UnknownToolError


def list_tools() -> list[dict[str, Any]]:
    """Return the MCP-style tool catalogue."""
    return [
        {
            "name": "scan_directory",
            "description": (
                "Recursively list files under a sandboxed directory with "
                "size, extension, and modification time. Supports depth "
                "and file-count limits."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "default": "."},
                    "max_depth": {"type": ["integer", "null"], "default": None},
                    "max_files": {"type": ["integer", "null"], "default": None},
                    "include_hidden": {"type": "boolean", "default": False},
                },
                "required": [],
                "additionalProperties": False,
            },
        },
        {
            "name": "inspect_text",
            "description": (
                "Inspect a text file: detected encoding, line count, and "
                "first/last line previews."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "preview_lines": {"type": "integer", "default": 3},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "inspect_csv",
            "description": (
                "Inspect a CSV file: column names, row count, per-column "
                "type inference, null counts, and min/max/mean for "
                "numeric columns."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "delimiter": {"type": ["string", "null"], "default": None},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "inspect_json",
            "description": (
                "Inspect a JSON file: top-level structure, key paths, "
                "and maximum nesting depth."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "max_key_paths": {"type": "integer", "default": 200},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "find_duplicates",
            "description": (
                "Find duplicate files by size grouping then SHA-256 "
                "hashing; reports duplicate groups and reclaimable bytes."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "default": "."},
                    "min_size_bytes": {"type": "integer", "default": 1},
                },
                "required": [],
                "additionalProperties": False,
            },
        },
        {
            "name": "stream_stats",
            "description": (
                "Stream a file in chunks to count bytes and lines and "
                "compute top word frequencies without loading it whole."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "top_n": {"type": "integer", "default": 10},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "inspect_log",
            "description": (
                "Inspect a log file: DEBUG/INFO/WARN/ERROR/FATAL level "
                "counts, error lines with line numbers, ISO timestamp "
                "time range, and a log-likelihood heuristic flag."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "max_error_lines": {"type": "integer", "default": 20},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "inspect_markdown",
            "description": (
                "Inspect a Markdown file: heading outline with per-level "
                "counts, link and image extraction with external URL "
                "counts, fenced code-block languages, and word counts."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "inspect_jsonl",
            "description": (
                "Inspect a JSON Lines file: record and blank-line counts, "
                "bad-line report with line numbers, top-level key "
                "frequency, and record type counts."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "max_bad_lines": {"type": "integer", "default": 20},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "sniff_file_type",
            "description": (
                "Detect a file's real type from magic bytes (PNG, JPEG, "
                "PDF, ZIP, SQLite, ELF, TAR, and more) and flag when it "
                "disagrees with the type claimed by its extension."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "search_content",
            "description": (
                "Grep-like literal or regex search over sandboxed text "
                "files with optional case-insensitivity, context lines, "
                "and a match cap; binary files are skipped."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "path": {"type": "string", "default": "."},
                    "regex": {"type": "boolean", "default": False},
                    "ignore_case": {"type": "boolean", "default": False},
                    "context_lines": {"type": "integer", "default": 0},
                    "max_matches": {"type": "integer", "default": 100},
                },
                "required": ["pattern"],
                "additionalProperties": False,
            },
        },
        {
            "name": "find_near_duplicates",
            "description": (
                "Find near-duplicate text files by word-shingle Jaccard "
                "similarity above a threshold."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "default": "."},
                    "threshold": {"type": "number", "default": 0.8},
                    "shingle_size": {"type": "integer", "default": 3},
                },
                "required": [],
                "additionalProperties": False,
            },
        },
        {
            "name": "snapshot_directory",
            "description": (
                "Snapshot a directory tree as per-file size and SHA-256 "
                "entries with a deterministic snapshot id."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "default": "."},
                },
                "required": [],
                "additionalProperties": False,
            },
        },
        {
            "name": "diff_snapshots",
            "description": (
                "Diff two snapshot dicts: added, removed, changed, and "
                "moved (same SHA-256 at a new path) files, plus the "
                "unchanged count."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "old": {"type": "object"},
                    "new": {"type": "object"},
                },
                "required": ["old", "new"],
                "additionalProperties": False,
            },
        },
        {
            "name": "compare_csv_schema",
            "description": (
                "Compare two CSV schemas: added, removed, and common "
                "columns, retyped columns, row counts, and whether the "
                "schemas are identical."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path_a": {"type": "string"},
                    "path_b": {"type": "string"},
                },
                "required": ["path_a", "path_b"],
                "additionalProperties": False,
            },
        },
        {
            "name": "audit_report",
            "description": (
                "Audit a directory tree: counts by extension and detected "
                "type, largest files, empty files, exact-duplicate "
                "summary, and extension mismatches. Format summary "
                "returns the report dict; markdown and json return the "
                "rendered report as a string. Nothing is written."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "default": "."},
                    "largest_n": {"type": "integer", "default": 10},
                    "format": {
                        "type": "string",
                        "enum": ["summary", "markdown", "json"],
                        "default": "summary",
                    },
                },
                "required": [],
                "additionalProperties": False,
            },
        },
    ]


_TOOL_NAMES = {tool["name"] for tool in list_tools()}

_ALLOWED_ARGS: dict[str, set[str]] = {
    "scan_directory": {"path", "max_depth", "max_files", "include_hidden"},
    "inspect_text": {"path", "preview_lines"},
    "inspect_csv": {"path", "delimiter"},
    "inspect_json": {"path", "max_key_paths"},
    "find_duplicates": {"path", "min_size_bytes"},
    "stream_stats": {"path", "top_n"},
    "inspect_log": {"path", "max_error_lines"},
    "inspect_markdown": {"path"},
    "inspect_jsonl": {"path", "max_bad_lines"},
    "sniff_file_type": {"path"},
    "search_content": {
        "pattern",
        "path",
        "regex",
        "ignore_case",
        "context_lines",
        "max_matches",
    },
    "find_near_duplicates": {"path", "threshold", "shingle_size"},
    "snapshot_directory": {"path"},
    "diff_snapshots": {"old", "new"},
    "compare_csv_schema": {"path_a", "path_b"},
    "audit_report": {"path", "largest_n", "format"},
}


def _require(args: dict[str, Any], key: str, tool: str) -> Any:
    if key not in args or args[key] is None:
        raise InvalidArgumentError(f"Tool {tool!r} requires argument {key!r}")
    return args[key]


def call_tool(
    analyst: FileAnalyst, name: str, args: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Dispatch an MCP-style tool call against *analyst*.

    Raises :class:`~mcp_files_analyst.errors.UnknownToolError` for an
    unregistered name and
    :class:`~mcp_files_analyst.errors.InvalidArgumentError` for missing
    or unexpected arguments. Sandbox violations propagate unchanged.
    The ``audit_report`` tool returns the report dict for
    ``format="summary"`` and ``{"format": ..., "content": <str>}``
    for the markdown/json renderings.
    """
    if name not in _TOOL_NAMES:
        raise UnknownToolError(f"Unknown tool: {name!r}")
    args = dict(args or {})

    unexpected = set(args) - _ALLOWED_ARGS[name]
    if unexpected:
        raise InvalidArgumentError(
            f"Tool {name!r} got unexpected arguments: {sorted(unexpected)}"
        )

    if name == "scan_directory":
        return analyst.scan_directory(
            path=args.get("path", "."),
            max_depth=args.get("max_depth"),
            max_files=args.get("max_files"),
            include_hidden=args.get("include_hidden", False),
        )
    if name == "inspect_text":
        return analyst.inspect_text(
            path=_require(args, "path", name),
            preview_lines=args.get("preview_lines", 3),
        )
    if name == "inspect_csv":
        return analyst.inspect_csv(
            path=_require(args, "path", name),
            delimiter=args.get("delimiter"),
        )
    if name == "inspect_json":
        return analyst.inspect_json(
            path=_require(args, "path", name),
            max_key_paths=args.get("max_key_paths", 200),
        )
    if name == "find_duplicates":
        return analyst.find_duplicates(
            path=args.get("path", "."),
            min_size_bytes=args.get("min_size_bytes", 1),
        )
    if name == "stream_stats":
        return analyst.stream_stats(
            path=_require(args, "path", name),
            top_n=args.get("top_n", 10),
        )
    if name == "inspect_log":
        return analyst.inspect_log(
            path=_require(args, "path", name),
            max_error_lines=args.get("max_error_lines", 20),
        )
    if name == "inspect_markdown":
        return analyst.inspect_markdown(path=_require(args, "path", name))
    if name == "inspect_jsonl":
        return analyst.inspect_jsonl(
            path=_require(args, "path", name),
            max_bad_lines=args.get("max_bad_lines", 20),
        )
    if name == "sniff_file_type":
        return analyst.sniff_file_type(path=_require(args, "path", name))
    if name == "search_content":
        return analyst.search_content(
            pattern=_require(args, "pattern", name),
            path=args.get("path", "."),
            regex=args.get("regex", False),
            ignore_case=args.get("ignore_case", False),
            context_lines=args.get("context_lines", 0),
            max_matches=args.get("max_matches", 100),
        )
    if name == "find_near_duplicates":
        return analyst.find_near_duplicates(
            path=args.get("path", "."),
            threshold=args.get("threshold", 0.8),
            shingle_size=args.get("shingle_size", 3),
        )
    if name == "snapshot_directory":
        return analyst.snapshot_directory(path=args.get("path", "."))
    if name == "diff_snapshots":
        return analyst.diff_snapshots(
            old=_require(args, "old", name),
            new=_require(args, "new", name),
        )
    if name == "compare_csv_schema":
        return analyst.compare_csv_schema(
            path_a=_require(args, "path_a", name),
            path_b=_require(args, "path_b", name),
        )
    # audit_report
    report_format = args.get("format", "summary")
    if report_format not in ("summary", "markdown", "json"):
        raise InvalidArgumentError(
            f"Tool 'audit_report' format must be summary|markdown|json, "
            f"got {report_format!r}"
        )
    report_path = args.get("path", ".")
    largest_n = args.get("largest_n", 10)
    if report_format == "summary":
        return analyst.audit_report(path=report_path, largest_n=largest_n)
    if report_format == "markdown":
        return {
            "format": "markdown",
            "content": analyst.audit_report_markdown(
                path=report_path, largest_n=largest_n
            ),
        }
    return {
        "format": "json",
        "content": analyst.audit_report_json(
            path=report_path, largest_n=largest_n
        ),
    }
