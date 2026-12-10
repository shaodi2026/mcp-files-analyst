"""Deterministic benchmark for mcp-files-analyst.

Builds a seeded temporary tree of about 2,000 files (plus one large
file for streaming statistics), then times the main operations.
Content generation is seeded, so the workload is identical on every
run; only the wall-clock numbers vary. Run with:

    PYTHONPATH=src python benchmarks/bench.py
"""

from __future__ import annotations

import os
import random
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_files_analyst import FileAnalyst  # noqa: E402

SEED = 20261210
DIR_COUNT = 20
FILES_PER_DIR = 100
VOCAB = [f"word{i:03d}" for i in range(300)]


def build_tree(root: Path) -> dict[str, int]:
    rng = random.Random(SEED)
    stats = {"files": 0, "planted_duplicates": 0, "planted_near_pairs": 0}
    first_contents: list[str] = []
    for dir_index in range(DIR_COUNT):
        directory = root / f"dir{dir_index:02d}"
        directory.mkdir()
        for file_index in range(FILES_PER_DIR):
            token_count = rng.randrange(30, 60)
            tokens = [rng.choice(VOCAB) for _ in range(token_count)]
            if file_index % 25 == 0:
                tokens.append("needle-token")
            content = " ".join(tokens) + "\n"
            if dir_index == 0 and file_index < 10:
                first_contents.append(content)
            if file_index == 99 and dir_index < len(first_contents):
                # Exact duplicate of an early file.
                content = first_contents[dir_index]
                stats["planted_duplicates"] += 1
            path = directory / f"file{file_index:03d}.txt"
            path.write_text(content, encoding="utf-8")
            stats["files"] += 1
    # Planted near-duplicate pairs: copy with two token edits.
    for pair_index in range(20):
        source = root / f"dir{pair_index:02d}" / "file000.txt"
        tokens = source.read_text(encoding="utf-8").split()
        tokens[1] = "edited-token"
        tokens[-1] = "changed-token"
        target = root / f"dir{pair_index:02d}" / "near_copy.txt"
        target.write_text(" ".join(tokens) + "\n", encoding="utf-8")
        stats["files"] += 1
        stats["planted_near_pairs"] += 1
    # One large file for streaming statistics (~4 MiB).
    line = "alpha beta gamma delta alpha beta gamma\n"
    (root / "big.txt").write_text(line * 100000, encoding="utf-8")
    stats["files"] += 1
    return stats


def timed(label: str, fn) -> tuple[str, float]:
    start = time.perf_counter()
    detail = fn()
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return f"{label:<28} {elapsed_ms:9.1f} ms  {detail}", elapsed_ms


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        build_stats = build_tree(root)
        analyst = FileAnalyst(root)

        print("mcp-files-analyst benchmark (seeded, deterministic workload)")
        print(
            f"tree: {build_stats['files']} files, "
            f"{build_stats['planted_duplicates']} planted exact duplicates, "
            f"{build_stats['planted_near_pairs']} planted near-duplicate pairs"
        )
        print("-" * 78)

        rows: list[str] = []

        def do_scan() -> str:
            result = analyst.scan_directory()
            return (
                f"files={result['file_count']} "
                f"bytes={result['total_size_bytes']}"
            )

        rows.append(timed("scan_directory", do_scan)[0])

        def do_duplicates() -> str:
            result = analyst.find_duplicates()
            return (
                f"groups={result['group_count']} "
                f"reclaimable={result['total_reclaimable_bytes']}B"
            )

        rows.append(timed("find_duplicates", do_duplicates)[0])

        def do_near() -> str:
            result = analyst.find_near_duplicates(threshold=0.8)
            return f"pairs={result['pair_count']}"

        rows.append(timed("find_near_duplicates", do_near)[0])

        def do_search() -> str:
            result = analyst.search_content("needle-token")
            return (
                f"matches={result['total_matches']} "
                f"searched={result['files_searched']}"
            )

        rows.append(timed("search_content", do_search)[0])

        def do_snapshot_diff() -> str:
            before = analyst.snapshot_directory()
            target = root / "dir00" / "file001.txt"
            target.write_text("modified after snapshot\n", encoding="utf-8")
            os.rename(root / "dir01" / "file002.txt", root / "dir01" / "renamed.txt")
            (root / "dir02" / "file003.txt").unlink()
            (root / "dir03" / "added.txt").write_text("brand new\n", encoding="utf-8")
            after = analyst.snapshot_directory()
            diff = analyst.diff_snapshots(before, after)
            return (
                f"added={diff['added_count']} removed={diff['removed_count']} "
                f"changed={diff['changed_count']} moved={diff['moved_count']}"
            )

        rows.append(timed("snapshot+diff", do_snapshot_diff)[0])

        def do_audit() -> str:
            result = analyst.audit_report()
            return (
                f"files={result['file_count']} "
                f"dup_groups={result['duplicates']['group_count']} "
                f"mismatches={result['sniff_mismatch_count']}"
            )

        rows.append(timed("audit_report", do_audit)[0])

        def do_stream() -> str:
            result = analyst.stream_stats("big.txt", top_n=3)
            return (
                f"bytes={result['byte_count']} lines={result['line_count']} "
                f"words={result['word_count']}"
            )

        rows.append(timed("stream_stats (big file)", do_stream)[0])

        for row in rows:
            print(row)


if __name__ == "__main__":
    main()
