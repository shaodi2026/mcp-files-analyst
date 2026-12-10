"""Tests for mcp-files-analyst (unittest, tempfile-based fixtures)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "src")
)

from mcp_files_analyst import (  # noqa: E402
    FileAnalyst,
    InvalidArgumentError,
    SandboxViolationError,
    UnknownToolError,
    call_tool,
    list_tools,
)


class AnalystTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "sandbox"
        self.root.mkdir()
        self.outside = Path(self._tmp.name) / "outside"
        self.outside.mkdir()
        (self.outside / "secret.txt").write_text("top secret\n", encoding="utf-8")
        self.analyst = FileAnalyst(self.root)

    def write(self, rel: str, content: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path


class TestScanDirectory(AnalystTestCase):
    def test_scan_lists_files_with_metadata(self) -> None:
        self.write("a.txt", "hello\n")
        self.write("sub/b.csv", "x,y\n1,2\n")
        result = self.analyst.scan_directory()
        self.assertEqual(result["file_count"], 2)
        paths = [f["path"] for f in result["files"]]
        self.assertEqual(paths, ["a.txt", "sub/b.csv"])
        by_path = {f["path"]: f for f in result["files"]}
        self.assertEqual(by_path["a.txt"]["extension"], ".txt")
        self.assertEqual(by_path["a.txt"]["size_bytes"], 6)
        self.assertEqual(by_path["sub/b.csv"]["depth"], 2)
        self.assertIn("modified_time", by_path["a.txt"])
        self.assertEqual(
            result["total_size_bytes"],
            sum(f["size_bytes"] for f in result["files"]),
        )

    def test_scan_empty_directory(self) -> None:
        result = self.analyst.scan_directory()
        self.assertEqual(result["file_count"], 0)
        self.assertEqual(result["files"], [])
        self.assertEqual(result["total_size_bytes"], 0)
        self.assertFalse(result["truncated"])

    def test_scan_max_depth(self) -> None:
        self.write("top.txt", "a")
        self.write("sub/mid.txt", "b")
        self.write("sub/deep/low.txt", "c")
        result = self.analyst.scan_directory(max_depth=1)
        self.assertEqual([f["path"] for f in result["files"]], ["top.txt"])
        result2 = self.analyst.scan_directory(max_depth=2)
        self.assertEqual(
            [f["path"] for f in result2["files"]],
            ["sub/mid.txt", "top.txt"],
        )

    def test_scan_max_files_truncates(self) -> None:
        for i in range(5):
            self.write(f"f{i}.txt", "x")
        result = self.analyst.scan_directory(max_files=2)
        self.assertEqual(result["file_count"], 2)
        self.assertTrue(result["truncated"])


class TestSandbox(AnalystTestCase):
    def test_dotdot_traversal_blocked(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.inspect_text("../outside/secret.txt")

    def test_nested_dotdot_traversal_blocked(self) -> None:
        self.write("sub/ok.txt", "ok")
        with self.assertRaises(SandboxViolationError):
            self.analyst.inspect_text("sub/../../outside/secret.txt")

    def test_absolute_path_outside_blocked(self) -> None:
        with self.assertRaises(SandboxViolationError):
            self.analyst.inspect_text(str(self.outside / "secret.txt"))

    def test_absolute_path_inside_allowed(self) -> None:
        target = self.write("inside.txt", "line\n")
        result = self.analyst.inspect_text(str(target))
        self.assertEqual(result["path"], "inside.txt")
        self.assertEqual(result["line_count"], 1)

    def test_symlink_file_escape_blocked(self) -> None:
        link = self.root / "escape.txt"
        try:
            link.symlink_to(self.outside / "secret.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported")
        with self.assertRaises(SandboxViolationError):
            self.analyst.inspect_text("escape.txt")

    def test_symlink_dir_escape_blocked_and_skipped_in_scan(self) -> None:
        link = self.root / "escape_dir"
        try:
            link.symlink_to(self.outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported")
        with self.assertRaises(SandboxViolationError):
            self.analyst.scan_directory("escape_dir")
        self.write("real.txt", "real")
        result = self.analyst.scan_directory()
        paths = [f["path"] for f in result["files"]]
        self.assertEqual(paths, ["real.txt"])
        self.assertNotIn("escape_dir/secret.txt", paths)

    def test_symlink_inside_allowed(self) -> None:
        self.write("real.txt", "data\n")
        link = self.root / "alias.txt"
        try:
            link.symlink_to(self.root / "real.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported")
        result = self.analyst.inspect_text("alias.txt")
        self.assertEqual(result["line_count"], 1)

    def test_scan_symlink_file_escape_skipped(self) -> None:
        self.write("real.txt", "real")
        link = self.root / "escape.txt"
        try:
            link.symlink_to(self.outside / "secret.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not supported")
        result = self.analyst.scan_directory()
        self.assertEqual([f["path"] for f in result["files"]], ["real.txt"])
        self.assertIn("escape.txt", result["skipped_escapes"])


class TestInspectText(AnalystTestCase):
    def test_text_preview_and_encoding(self) -> None:
        self.write("notes.txt", "one\ntwo\nthree\nfour\nfive\n")
        result = self.analyst.inspect_text("notes.txt", preview_lines=2)
        self.assertEqual(result["encoding"], "utf-8")
        self.assertFalse(result["is_binary"])
        self.assertEqual(result["line_count"], 5)
        self.assertEqual(result["first_lines"], ["one", "two"])
        self.assertEqual(result["last_lines"], ["four", "five"])

    def test_empty_text_file(self) -> None:
        self.write("empty.txt", "")
        result = self.analyst.inspect_text("empty.txt")
        self.assertEqual(result["line_count"], 0)
        self.assertEqual(result["first_lines"], [])
        self.assertEqual(result["last_lines"], [])

    def test_utf8_sig_encoding_detected(self) -> None:
        path = self.root / "bom.txt"
        path.write_bytes(b"\xef\xbb\xbfhello\n")
        result = self.analyst.inspect_text("bom.txt")
        self.assertEqual(result["encoding"], "utf-8-sig")
        self.assertEqual(result["line_count"], 1)


class TestInspectCsv(AnalystTestCase):
    def test_csv_stats(self) -> None:
        self.write(
            "data.csv",
            "name,age,score,active\n"
            "alice,30,9.5,true\n"
            "bob,25,7.0,false\n"
            "carol,,8.5,true\n",
        )
        result = self.analyst.inspect_csv("data.csv")
        self.assertEqual(result["columns"], ["name", "age", "score", "active"])
        self.assertEqual(result["row_count"], 3)

        age = result["column_stats"]["age"]
        self.assertEqual(age["type"], "integer")
        self.assertEqual(age["null_count"], 1)
        self.assertEqual(age["non_null_count"], 2)
        self.assertEqual(age["min"], 25)
        self.assertEqual(age["max"], 30)
        self.assertAlmostEqual(age["mean"], 27.5)

        score = result["column_stats"]["score"]
        self.assertEqual(score["type"], "float")
        self.assertAlmostEqual(score["mean"], 25.0 / 3.0)

        self.assertEqual(result["column_stats"]["name"]["type"], "string")
        self.assertEqual(result["column_stats"]["active"]["type"], "boolean")

    def test_csv_empty_column_type(self) -> None:
        self.write("sparse.csv", "a,b\n1,\n2,\n")
        result = self.analyst.inspect_csv("sparse.csv")
        self.assertEqual(result["column_stats"]["b"]["type"], "empty")
        self.assertEqual(result["column_stats"]["b"]["null_count"], 2)


class TestInspectJson(AnalystTestCase):
    def test_json_object_structure(self) -> None:
        payload = {
            "user": {"name": "alice", "tags": ["a", "b"]},
            "items": [{"id": 1}, {"id": 2, "meta": {"ok": True}}],
            "count": 2,
        }
        self.write("data.json", json.dumps(payload))
        result = self.analyst.inspect_json("data.json")
        self.assertEqual(result["top_level_type"], "object")
        self.assertEqual(result["top_level_keys"], ["count", "items", "user"])
        self.assertIn("user.name", result["key_paths"])
        self.assertIn("items[].id", result["key_paths"])
        self.assertIn("items[].meta.ok", result["key_paths"])
        # root(0) -> items(1) -> [](2) -> meta(3) -> ok(4) is deepest scalar path
        self.assertGreaterEqual(result["max_depth"], 3)
        # root, user, items[0], items[1], and items[1].meta
        self.assertEqual(result["counts"]["objects"], 5)

    def test_json_array_top_level(self) -> None:
        self.write("arr.json", json.dumps([1, "two", {"three": 3}]))
        result = self.analyst.inspect_json("arr.json")
        self.assertEqual(result["top_level_type"], "array")
        self.assertEqual(result["length"], 3)
        self.assertEqual(
            result["element_types"], ["number", "object", "string"]
        )

    def test_invalid_json_raises(self) -> None:
        self.write("bad.json", "{not json")
        with self.assertRaises(Exception):
            self.analyst.inspect_json("bad.json")


class TestDuplicates(AnalystTestCase):
    def test_duplicate_detection(self) -> None:
        self.write("a.txt", "same content here")
        self.write("sub/b.txt", "same content here")
        self.write("c.txt", "same content here")
        self.write("unique.txt", "different!")
        # Same size, different content: must not be grouped as duplicates.
        self.write("same_size_1.txt", "AAAA")
        self.write("same_size_2.txt", "BBBB")

        result = self.analyst.find_duplicates()
        self.assertEqual(result["group_count"], 1)
        group = result["duplicate_groups"][0]
        self.assertEqual(group["count"], 3)
        self.assertEqual(
            group["files"], ["a.txt", "c.txt", "sub/b.txt"]
        )
        size = len("same content here".encode("utf-8"))
        self.assertEqual(group["size_bytes"], size)
        self.assertEqual(group["reclaimable_bytes"], size * 2)
        self.assertEqual(result["total_reclaimable_bytes"], size * 2)
        self.assertEqual(result["duplicate_file_count"], 3)

    def test_no_duplicates(self) -> None:
        self.write("a.txt", "one")
        self.write("b.txt", "two!")
        result = self.analyst.find_duplicates()
        self.assertEqual(result["group_count"], 0)
        self.assertEqual(result["total_reclaimable_bytes"], 0)

    def test_duplicates_empty_directory(self) -> None:
        result = self.analyst.find_duplicates()
        self.assertEqual(result["group_count"], 0)
        self.assertEqual(result["duplicate_groups"], [])


class TestStreamStats(AnalystTestCase):
    def test_stream_stats_counts(self) -> None:
        self.write("log.txt", "Hello world hello\nWorld of code\nhello")
        result = self.analyst.stream_stats("log.txt", top_n=2)
        self.assertEqual(result["byte_count"], len(b"Hello world hello\nWorld of code\nhello"))
        self.assertEqual(result["line_count"], 3)
        self.assertEqual(result["word_count"], 7)
        self.assertEqual(result["unique_word_count"], 4)
        self.assertEqual(
            result["top_words"],
            [{"word": "hello", "count": 3}, {"word": "world", "count": 2}],
        )

    def test_stream_stats_empty_file(self) -> None:
        self.write("empty.txt", "")
        result = self.analyst.stream_stats("empty.txt")
        self.assertEqual(result["byte_count"], 0)
        self.assertEqual(result["line_count"], 0)
        self.assertEqual(result["word_count"], 0)
        self.assertEqual(result["top_words"], [])

    def test_stream_stats_large_repeated_content(self) -> None:
        # ~200 KB of repeated lines exercises multi-chunk streaming.
        line = "alpha beta gamma alpha\n"
        self.write("big.txt", line * 8000)
        result = self.analyst.stream_stats("big.txt", top_n=3)
        self.assertEqual(result["line_count"], 8000)
        self.assertEqual(result["byte_count"], len(line.encode()) * 8000)
        top = {entry["word"]: entry["count"] for entry in result["top_words"]}
        self.assertEqual(top["alpha"], 16000)
        self.assertEqual(top["beta"], 8000)


class TestToolInterface(AnalystTestCase):
    def test_list_tools_shape(self) -> None:
        tools = list_tools()
        names = [t["name"] for t in tools]
        self.assertEqual(
            names,
            [
                "scan_directory",
                "inspect_text",
                "inspect_csv",
                "inspect_json",
                "find_duplicates",
                "stream_stats",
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
            ],
        )
        for tool in tools:
            self.assertIn("description", tool)
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertIn("properties", tool["inputSchema"])

    def test_call_tool_dispatch(self) -> None:
        self.write("a.txt", "hello\nworld\n")
        scan = call_tool(self.analyst, "scan_directory", {})
        self.assertEqual(scan["file_count"], 1)
        text = call_tool(self.analyst, "inspect_text", {"path": "a.txt"})
        self.assertEqual(text["line_count"], 2)
        stats = call_tool(
            self.analyst, "stream_stats", {"path": "a.txt", "top_n": 1}
        )
        self.assertEqual(stats["word_count"], 2)

    def test_call_tool_unknown_raises(self) -> None:
        with self.assertRaises(UnknownToolError):
            call_tool(self.analyst, "delete_everything", {})

    def test_call_tool_missing_argument_raises(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            call_tool(self.analyst, "inspect_text", {})

    def test_call_tool_unexpected_argument_raises(self) -> None:
        with self.assertRaises(InvalidArgumentError):
            call_tool(
                self.analyst,
                "inspect_text",
                {"path": "a.txt", "write": True},
            )

    def test_call_tool_sandbox_violation_propagates(self) -> None:
        with self.assertRaises(SandboxViolationError):
            call_tool(
                self.analyst,
                "inspect_text",
                {"path": "../outside/secret.txt"},
            )


if __name__ == "__main__":
    unittest.main()
