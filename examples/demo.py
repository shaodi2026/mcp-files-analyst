"""Runnable demo for mcp-files-analyst v2.

Builds a small sample tree in a temporary directory — including a log
file, a Markdown guide, a JSONL file with a bad line, a mislabeled
PNG-bytes file, a near-duplicate pair, and a CSV pair with schema
drift — then runs the tools through the MCP-style interface and
prints compact deterministic results. Run with:

    PYTHONPATH=src python examples/demo.py
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_files_analyst import FileAnalyst, call_tool, list_tools  # noqa: E402

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def build_tree(root: Path) -> None:
    (root / "notes.txt").write_text(
        "alpha beta gamma\nalpha beta\nalpha\nlast line here\n",
        encoding="utf-8",
    )
    (root / "copy_of_notes.txt").write_text(
        "alpha beta gamma\nalpha beta\nalpha\nlast line here\n",
        encoding="utf-8",
    )
    (root / "people.csv").write_text(
        "name,age,score\nalice,30,9.5\nbob,25,7.0\ncarol,,8.5\n",
        encoding="utf-8",
    )
    (root / "people_v2.csv").write_text(
        "name,age,score,email\n"
        "alice,30,high,alice@example.com\n"
        "bob,25,low,bob@example.com\n",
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
    (root / "app.log").write_text(
        "2026-12-10 08:00:01 INFO service starting\n"
        "2026-12-10 08:00:02 DEBUG loading config\n"
        "2026-12-10T08:00:03 WARNING cache is cold\n"
        "2026-12-10 08:00:04 ERROR database unreachable\n"
        "2026-12-10 08:00:05 INFO retrying connection\n"
        "2026-12-10 08:00:06 CRITICAL giving up\n",
        encoding="utf-8",
    )
    (root / "guide.md").write_text(
        "# Demo Guide\n"
        "\n"
        "Start with the [project page](https://example.com/project) "
        "or the [local notes](notes.txt).\n"
        "\n"
        "## Setup\n"
        "\n"
        "![architecture](https://cdn.example.com/arch.png)\n"
        "\n"
        "```python\n"
        "print('hello')\n"
        "```\n"
        "\n"
        "```bash\n"
        "echo done\n"
        "```\n",
        encoding="utf-8",
    )
    (root / "events.jsonl").write_text(
        '{"id": 1, "kind": "click"}\n'
        '{"id": 2, "kind": "view", "user": "alice"}\n'
        "{broken json line\n"
        "\n"
        '{"id": 3, "kind": "click"}\n',
        encoding="utf-8",
    )
    (root / "photo.txt").write_bytes(PNG_BYTES)
    (root / "draft_a.txt").write_text(
        "the quick brown fox jumps over the lazy dog near the river bank\n",
        encoding="utf-8",
    )
    (root / "draft_b.txt").write_text(
        "the quick brown fox jumps over the lazy dog near the stream bank\n",
        encoding="utf-8",
    )
    (root / "empty.txt").write_text("", encoding="utf-8")


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        build_tree(root)
        analyst = FileAnalyst(root)

        print("== Tools ==")
        print(", ".join(tool["name"] for tool in list_tools()))

        print("\n== scan_directory ==")
        scan = call_tool(analyst, "scan_directory", {})
        for entry in scan["files"]:
            print(
                f"{entry['path']}  {entry['size_bytes']} bytes  "
                f"ext={entry['extension'] or '(none)'}"
            )
        print(
            f"file_count={scan['file_count']} "
            f"total_size_bytes={scan['total_size_bytes']}"
        )

        print("\n== inspect_text notes.txt ==")
        text = call_tool(
            analyst, "inspect_text", {"path": "notes.txt", "preview_lines": 2}
        )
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

        print("\n== inspect_log app.log ==")
        log = call_tool(analyst, "inspect_log", {"path": "app.log"})
        print(f"is_log={log['is_log']} line_count={log['line_count']}")
        print(f"level_counts={log['level_counts']}")
        print(
            f"time_range={log['time_range']['first']} .. "
            f"{log['time_range']['last']} "
            f"({log['time_range']['timestamp_count']} timestamps)"
        )
        for error in log["error_lines"]:
            print(f"line {error['line_number']} [{error['level']}] {error['line']}")

        print("\n== inspect_markdown guide.md ==")
        md = call_tool(analyst, "inspect_markdown", {"path": "guide.md"})
        for heading in md["headings"]:
            print(
                f"h{heading['level']} line {heading['line_number']}: "
                f"{heading['text']}"
            )
        print(
            f"links={md['link_count']} external={md['external_link_count']} "
            f"images={md['image_count']} code_blocks={md['code_block_count']} "
            f"languages={md['code_languages']}"
        )
        print(f"word_count={md['word_count']} line_count={md['line_count']}")

        print("\n== inspect_jsonl events.jsonl ==")
        jsonl = call_tool(analyst, "inspect_jsonl", {"path": "events.jsonl"})
        print(
            f"records={jsonl['record_count']} blank={jsonl['blank_line_count']} "
            f"bad={jsonl['bad_line_count']}"
        )
        print(f"key_frequency={jsonl['key_frequency']}")
        for bad in jsonl["bad_lines"]:
            print(f"bad line {bad['line_number']}: {bad['error']}")

        print("\n== sniff_file_type photo.txt ==")
        sniffed = call_tool(analyst, "sniff_file_type", {"path": "photo.txt"})
        print(
            f"detected={sniffed['detected_type']} "
            f"expected={sniffed['expected_from_extension']} "
            f"mismatch={sniffed['mismatch']}"
        )
        print(f"magic_hex={sniffed['magic_hex']}")

        print("\n== search_content 'alpha' ==")
        search = call_tool(analyst, "search_content", {"pattern": "alpha"})
        print(
            f"total_matches={search['total_matches']} "
            f"files_searched={search['files_searched']} "
            f"skipped_binary={search['files_skipped_binary']}"
        )
        for match in search["matches"]:
            print(f"{match['path']}:{match['line_number']}: {match['line']}")

        print("\n== find_near_duplicates ==")
        near = call_tool(
            analyst, "find_near_duplicates", {"threshold": 0.5}
        )
        print(f"pair_count={near['pair_count']}")
        for pair in near["pairs"]:
            print(
                f"{pair['file_a']} ~ {pair['file_b']} "
                f"similarity={pair['similarity']:.3f}"
            )

        print("\n== find_duplicates ==")
        dupes = call_tool(analyst, "find_duplicates", {})
        print(
            f"group_count={dupes['group_count']} "
            f"total_reclaimable_bytes={dupes['total_reclaimable_bytes']}"
        )
        for group in dupes["duplicate_groups"]:
            print(
                f"{group['files']} size={group['size_bytes']} "
                f"reclaimable={group['reclaimable_bytes']}"
            )

        print("\n== snapshot + diff ==")
        before = call_tool(analyst, "snapshot_directory", {})
        print(
            f"snapshot_id={before['snapshot_id'][:12]}... "
            f"files={before['file_count']}"
        )
        (root / "notes.txt").write_text(
            "alpha beta gamma\nalpha beta\nalpha\nedited last line\n",
            encoding="utf-8",
        )
        os.rename(root / "draft_b.txt", root / "draft_final.txt")
        after = call_tool(analyst, "snapshot_directory", {})
        diff = call_tool(
            analyst, "diff_snapshots", {"old": before, "new": after}
        )
        print(
            f"added={diff['added']} removed={diff['removed']} "
            f"changed={[c['path'] for c in diff['changed']]} "
            f"moved={[(m['from_path'], m['to_path']) for m in diff['moved']]} "
            f"unchanged={diff['unchanged_count']}"
        )

        print("\n== compare_csv_schema people.csv -> people_v2.csv ==")
        drift = call_tool(
            analyst,
            "compare_csv_schema",
            {"path_a": "people.csv", "path_b": "people_v2.csv"},
        )
        print(
            f"added={drift['added_columns']} removed={drift['removed_columns']} "
            f"common={drift['common_columns']}"
        )
        print(f"retyped={drift['retyped_columns']}")
        print(
            f"rows {drift['row_count_a']} -> {drift['row_count_b']} "
            f"identical_schema={drift['identical_schema']}"
        )

        print("\n== audit_report ==")
        audit = call_tool(analyst, "audit_report", {"largest_n": 3})
        print(
            f"files={audit['file_count']} bytes={audit['total_size_bytes']} "
            f"empty={audit['empty_file_count']} "
            f"mismatches={audit['sniff_mismatch_count']}"
        )
        print(f"by_extension={audit['by_extension']}")
        print(f"by_type={audit['by_type']}")
        for entry in audit["largest_files"]:
            print(f"largest: {entry['path']} {entry['size_bytes']} bytes")
        for mismatch in audit["sniff_mismatches"]:
            print(
                f"mismatch: {mismatch['path']} detected="
                f"{mismatch['detected_type']} expected="
                f"{mismatch['expected_from_extension']}"
            )

        print("\n== stream_stats notes.txt ==")
        stats = call_tool(
            analyst, "stream_stats", {"path": "notes.txt", "top_n": 3}
        )
        print(
            f"byte_count={stats['byte_count']} line_count={stats['line_count']} "
            f"word_count={stats['word_count']}"
        )
        print(f"top_words={stats['top_words']}")


if __name__ == "__main__":
    main()
