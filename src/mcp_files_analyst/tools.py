"""MCP-style tool registry and dispatcher.

This module mirrors the shape of the Model Context Protocol tool
interface — a list of tools, each with ``name``, ``description`` and a
JSON-Schema ``inputSchema``, plus a ``call_tool(name, args)`` dispatch
function — without depending on any MCP SDK. Every tool is read-only
and confined to the analyst's sandbox root.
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
    ]


_TOOL_NAMES = {tool["name"] for tool in list_tools()}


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
    """
    if name not in _TOOL_NAMES:
        raise UnknownToolError(f"Unknown tool: {name!r}")
    args = dict(args or {})

    allowed: dict[str, set[str]] = {
        "scan_directory": {"path", "max_depth", "max_files", "include_hidden"},
        "inspect_text": {"path", "preview_lines"},
        "inspect_csv": {"path", "delimiter"},
        "inspect_json": {"path", "max_key_paths"},
        "find_duplicates": {"path", "min_size_bytes"},
        "stream_stats": {"path", "top_n"},
    }
    unexpected = set(args) - allowed[name]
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
    # stream_stats
    return analyst.stream_stats(
        path=_require(args, "path", name),
        top_n=args.get("top_n", 10),
    )
