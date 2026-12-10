"""v2 tests: tool dispatch for every new tool, sandbox escapes on the
new methods, and argument/error-path coverage."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import mcp_files_analyst  # noqa: E402
from mcp_files_analyst import (  # noqa: E402
    FileAnalyst,
    InvalidArgumentError,
    PathNotFoundAnalystError,
    SandboxViolationError,
    UnknownToolError,
    UnsupportedFormatError,
    call_tool,
    list_tools,
)

NEW_TOOLS = [
    "inspect_log",
    "inspect_markdown",
    "inspect_jsonl",
    "sniff_file_type",
    "search_content",
    "find_near_duplicates",
    "snapshot_directory",
    "diff_snapshots",
    "compare_csv_schema",
    "audit_report",
]


class V2ToolsErrorsTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "sandbox"
        self.root.mkdir()
        self.outside = Path(self._tmp.name) / "outside"
        self.outside.mkdir()
        (self.outside / "secret.txt").write_text("secret\n", encoding="utf-8")
        self.analyst = FileAnalyst(self.root)
        self.write("app.log", "2026-12-10 08:00:00 INFO start\nERROR boom\n")
        self.write("doc.md", "# Title\n\n[text](https://example.com)\n")
        self.write("data.jsonl", '{"id": 1}\nbroken\n')
        self.write("a.csv", "id,score\n1,10\n")
        self.write("b.csv", "id,score\n1,high\n")
        self.write("notes.txt", "alpha beta gamma delta epsilon\n")
        self.write("notes2.txt", "alpha beta gamma delta zeta\n")

    def write(self, rel: str, content: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path


class TestNewToolDispatch(V2ToolsErrorsTestCase):
    def test_inspect_log_tool(self) -> None:
        result = call_tool(self.analyst, "inspect_log", {"path": "app.log"})
        self.assertEqual(result["level_counts"]["ERROR"], 1)

    def test_inspect_markdown_tool(self) -> None:
        result = call_tool(self.analyst, "inspect_markdown", {"path": "doc.md"})
        self.assertEqual(result["heading_count"], 1)
        self.assertEqual(result["external_link_count"], 1)

    def test_inspect_jsonl_tool(self) -> None:
        result = call_tool(
            self.analyst, "inspect_jsonl", {"path": "data.jsonl", "max_bad_lines": 5}
        )
        self.assertEqual(result["bad_line_count"], 1)

    def test_sniff_file_type_tool(self) -> None:
        result = call_tool(self.analyst, "sniff_file_type", {"path": "notes.txt"})
        self.assertEqual(result["detected_type"], "text")

    def test_search_content_tool(self) -> None:
        result = call_tool(self.analyst, "search_content", {"pattern": "alpha"})
        self.assertEqual(result["total_matches"], 2)

    def test_find_near_duplicates_tool(self) -> None:
        result = call_tool(
            self.analyst, "find_near_duplicates", {"threshold": 0.3}
        )
        self.assertGreaterEqual(result["pair_count"], 1)

    def test_snapshot_and_diff_tools(self) -> None:
        snap = call_tool(self.analyst, "snapshot_directory", {})
        self.assertIn("snapshot_id", snap)
        diff = call_tool(
            self.analyst, "diff_snapshots", {"old": snap, "new": snap}
        )
        self.assertEqual(diff["unchanged_count"], snap["file_count"])

    def test_compare_csv_schema_tool(self) -> None:
        result = call_tool(
            self.analyst,
            "compare_csv_schema",
            {"path_a": "a.csv", "path_b": "b.csv"},
        )
        self.assertEqual(result["retyped_columns"][0]["column"], "score")

    def test_audit_report_tool_summary(self) -> None:
        result = call_tool(self.analyst, "audit_report", {})
        self.assertIn("by_extension", result)
        self.assertEqual(result["file_count"], 7)

    def test_audit_report_tool_markdown(self) -> None:
        result = call_tool(self.analyst, "audit_report", {"format": "markdown"})
        self.assertEqual(result["format"], "markdown")
        self.assertIn("# File Audit Report", result["content"])

    def test_audit_report_tool_json(self) -> None:
        result = call_tool(self.analyst, "audit_report", {"format": "json"})
        self.assertEqual(result["format"], "json")
        self.assertEqual(json.loads(result["content"])["file_count"], 7)

    def test_audit_report_tool_bad_format(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            call_tool(self.analyst, "audit_report", {"format": "yaml"})

    def test_every_new_tool_rejects_unknown_argument(self) -> None:
        for name in NEW_TOOLS:
            with self.subTest(tool=name):
                with self.assertRaises(InvalidArgumentError):
                    call_tool(self.analyst, name, {"bogus_arg": 1})

    def test_missing_required_arguments(self) -> None:
        cases = [
            ("inspect_log", {}),
            ("inspect_markdown", {}),
            ("inspect_jsonl", {}),
            ("sniff_file_type", {}),
            ("search_content", {}),
            ("diff_snapshots", {"old": {"files": {}}}),
            ("compare_csv_schema", {"path_a": "a.csv"}),
        ]
        for name, args in cases:
            with self.subTest(tool=name):
                with self.assertRaises(InvalidArgumentError):
                    call_tool(self.analyst, name, args)

    def test_unknown_tool_still_raises(self) -> None:
        with self.assertRaises(UnknownToolError):
            call_tool(self.analyst, "write_file", {"path": "x"})

    def test_tool_schemas_well_formed(self) -> None:
        for tool in list_tools():
            with self.subTest(tool=tool["name"]):
                schema = tool["inputSchema"]
                self.assertFalse(schema["additionalProperties"])
                for required in schema["required"]:
                    self.assertIn(required, schema["properties"])


class TestSandboxEscapesV2(V2ToolsErrorsTestCase):
    ESCAPE = "../outside/secret.txt"

    def test_inspect_log_escape(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.inspect_log(self.ESCAPE)

    def test_inspect_markdown_escape(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.inspect_markdown(self.ESCAPE)

    def test_inspect_jsonl_escape(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.inspect_jsonl(self.ESCAPE)

    def test_sniff_escape(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.sniff_file_type(self.ESCAPE)

    def test_search_escape(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.search_content("secret", path="../outside")

    def test_near_duplicates_escape(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.find_near_duplicates(path="../outside")

    def test_snapshot_escape(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.snapshot_directory("../outside")

    def test_compare_csv_escape(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.compare_csv_schema("a.csv", self.ESCAPE)

    def test_audit_escape(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.audit_report("../outside")

    def test_absolute_outside_escape_via_tool(self) -> None:
        with self.assertRaises(SandboxViolationError):
            call_tool(
                self.analyst,
                "sniff_file_type",
                {"path": str(self.outside / "secret.txt")},
            )


class TestErrorPathsV2(V2ToolsErrorsTestCase):
    def test_missing_files_raise(self) -> None:
        for method in (
            self.analyst.inspect_log,
            self.analyst.inspect_markdown,
            self.analyst.inspect_jsonl,
            self.analyst.sniff_file_type,
        ):
            with self.subTest(method=method.__name__):
                with self.assertRaises(PathNotFoundAnalystError):
                    method("missing.txt")

    def test_negative_max_error_lines(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            self.analyst.inspect_log("app.log", max_error_lines=-1)

    def test_negative_max_bad_lines(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            self.analyst.inspect_jsonl("data.jsonl", max_bad_lines=-1)

    def test_threshold_bounds(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            self.analyst.find_near_duplicates(threshold=-0.1)
        with self.assertRaises(InvalidArgumentError):
            self.analyst.find_near_duplicates(threshold=1.1)
        # Boundary values are valid.
        self.analyst.find_near_duplicates(threshold=0.0)
        self.analyst.find_near_duplicates(threshold=1.0)

    def test_shingle_size_bounds(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            self.analyst.find_near_duplicates(shingle_size=0)

    def test_search_argument_bounds(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            self.analyst.search_content("")
        with self.assertRaises(InvalidArgumentError):
            self.analyst.search_content("alpha", context_lines=-1)
        with self.assertRaises(InvalidArgumentError):
            self.analyst.search_content("alpha", max_matches=0)

    def test_invalid_regex_via_tool(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            call_tool(
                self.analyst,
                "search_content",
                {"pattern": "(unclosed", "regex": True},
            )

    def test_negative_largest_n(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            self.analyst.audit_report(largest_n=-1)

    def test_binary_file_log_inspection_raises(self) -> None:
        (self.root / "img.log").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
        with self.assertRaises(UnsupportedFormatError):
            self.analyst.inspect_log("img.log")

    def test_directory_where_file_expected(self) -> None:
        (self.root / "subdir").mkdir()
        with self.assertRaises(Exception):
            self.analyst.inspect_markdown("subdir")

    def test_search_missing_path_raises(self) -> None:
        with self.assertRaises(PathNotFoundAnalystError):
            self.analyst.search_content("alpha", path="nope")

    def test_version_and_exports(self) -> None:
        self.assertEqual(mcp_files_analyst.__version__, "2.0.0")
        self.assertTrue(callable(mcp_files_analyst.word_shingles))
        self.assertTrue(callable(mcp_files_analyst.jaccard_similarity))
        self.assertIn("word_shingles", mcp_files_analyst.__all__)
        self.assertIn("jaccard_similarity", mcp_files_analyst.__all__)


if __name__ == "__main__":
    unittest.main()
