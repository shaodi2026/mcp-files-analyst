"""mcp-files-analyst: a read-only, sandboxed MCP-style file analyst.

Zero dependencies, Python 3.11+. See the README for the security model.
"""

from .analyst import FileAnalyst
from .errors import (
    AnalystError,
    InvalidArgumentError,
    NotADirectoryErrorAnalyst,
    NotAFileErrorAnalyst,
    PathNotFoundAnalystError,
    SandboxViolationError,
    UnknownToolError,
    UnsupportedFormatError,
)
from .tools import call_tool, list_tools

__version__ = "0.1.0"

__all__ = [
    "FileAnalyst",
    "call_tool",
    "list_tools",
    "AnalystError",
    "InvalidArgumentError",
    "NotADirectoryErrorAnalyst",
    "NotAFileErrorAnalyst",
    "PathNotFoundAnalystError",
    "SandboxViolationError",
    "UnknownToolError",
    "UnsupportedFormatError",
    "__version__",
]
