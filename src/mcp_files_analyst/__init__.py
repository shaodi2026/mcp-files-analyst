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
from .sniff import sniff_bytes
from .textkit import (
    diff_snapshot_dicts,
    jaccard_similarity,
    word_shingles,
)
from .tools import call_tool, list_tools

__version__ = "2.0.0"

__all__ = [
    "FileAnalyst",
    "call_tool",
    "list_tools",
    "word_shingles",
    "jaccard_similarity",
    "diff_snapshot_dicts",
    "sniff_bytes",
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
