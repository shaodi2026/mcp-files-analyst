"""Error types for mcp-files-analyst."""

from __future__ import annotations


class AnalystError(Exception):
    """Base class for all analyst errors."""


class SandboxViolationError(AnalystError):
    """Raised when a path would escape the configured sandbox root."""


class PathNotFoundAnalystError(AnalystError):
    """Raised when a sandboxed path does not exist."""


class NotAFileErrorAnalyst(AnalystError):
    """Raised when an operation requires a file but got something else."""


class NotADirectoryErrorAnalyst(AnalystError):
    """Raised when an operation requires a directory but got something else."""


class UnknownToolError(AnalystError):
    """Raised when call_tool receives an unregistered tool name."""


class InvalidArgumentError(AnalystError):
    """Raised when tool arguments are missing or invalid."""


class UnsupportedFormatError(AnalystError):
    """Raised when a file cannot be parsed as the requested format."""
