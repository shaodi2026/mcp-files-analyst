"""Runnable demo for mcp-files-analyst.

Builds a small sample tree in a temporary directory, runs every tool
through the MCP-style interface, and prints the results. Run with:

    PYTHONPATH=src python examples/demo.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_files_analyst import FileAnalyst, call_tool, list_tools  # noqa: E402


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "notes.txt").write_text(
            "alpha beta gamma\nalpha beta\nalpha\nlast line here\n",
            encoding="utf-8",
        )
        (root / "people.csv").write_text(
            "name,age,score\nalice,30,9.5\nbob,25,7.0\ncarol,,8.5\n",
            encoding="utf-8",
        )
        (root / "config.json").write_text(
            json.dumps(
                {
                    "service": {"name": "demo", "retries": 3},
                    "tags": ["alpha", "beta"],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (root / "copy_of_notes.txt").write_text(
            "alpha beta gamma\nalpha beta\nalpha\nlast line here\n",
            encoding="utf-8",
        )

        analyst = FileAnalyst(root)

        print("== Tools ==")
        for tool in list_tools():
            print(f"- {tool['name']}: {tool['description']}")

        print("\n== scan_directory ==")
        scan = call_tool(analyst, "scan_directory", {})
        for entry in scan["files"]:
            print(
                f"{entry['path']}  {entry['size_bytes']} bytes  "
                f"ext={entry['extension'] or '(none)'}"
            )
        print(f"file_count={scan['file_count']} total_size_bytes={scan['total_size_bytes']}")

        print("\n== inspect_text notes.txt ==")
        text = call_tool(analyst, "inspect_text", {"path": "notes.txt", "preview_lines": 2})
        print(f"encoding={text['encoding']} line_count={text['line_count']}")
        print(f"first_lines={text['first_lines']}")
        print(f"last_lines={text['last_lines']}")

        print("\n== inspect_csv people.csv ==")
        csv_result = call_tool(analyst, "inspect_csv", {"path": "people.csv"})
        print(f"columns={csv_result['columns']} row_count={csv_result['row_count']}")
        for col, stats in csv_result["column_stats"].items():
            print(f"{col}: {stats}")

        print("\n== inspect_json config.json ==")
        json_result = call_tool(analyst, "inspect_json", {"path": "config.json"})
        print(f"top_level_type={json_result['top_level_type']}")
        print(f"top_level_keys={json_result['top_level_keys']}")
        print(f"max_depth={json_result['max_depth']}")
        print(f"key_paths={json_result['key_paths']}")

        print("\n== find_duplicates ==")
        dupes = call_tool(analyst, "find_duplicates", {})
        print(f"group_count={dupes['group_count']} total_reclaimable_bytes={dupes['total_reclaimable_bytes']}")
        for group in dupes["duplicate_groups"]:
            print(f"{group['files']} size={group['size_bytes']} reclaimable={group['reclaimable_bytes']}")

        print("\n== stream_stats notes.txt ==")
        stats = call_tool(analyst, "stream_stats", {"path": "notes.txt", "top_n": 3})
        print(
            f"byte_count={stats['byte_count']} line_count={stats['line_count']} "
            f"word_count={stats['word_count']}"
        )
        print(f"top_words={stats['top_words']}")


if __name__ == "__main__":
    main()
