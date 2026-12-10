"""v2 tests: snapshots/diff, CSV schema drift, and audit reports.

Includes a randomized snapshot-diff check against a naive reference
over randomly mutated directory trees.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_files_analyst import (  # noqa: E402
    FileAnalyst,
    InvalidArgumentError,
    diff_snapshot_dicts,
)

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def sha_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def naive_diff(old: dict, new: dict) -> dict:
    """Independent naive snapshot-diff reference."""
    old_files = old["files"]
    new_files = new["files"]
    added_all = sorted(set(new_files) - set(old_files))
    removed_all = sorted(set(old_files) - set(new_files))
    changed = []
    unchanged = 0
    for rel in sorted(set(old_files) & set(new_files)):
        if old_files[rel]["sha256"] == new_files[rel]["sha256"]:
            unchanged += 1
        else:
            changed.append(rel)
    moved = []
    added = list(added_all)
    removed = list(removed_all)
    for rel_removed in list(removed_all):
        sha = old_files[rel_removed]["sha256"]
        partners = [a for a in added if new_files[a]["sha256"] == sha]
        if partners:
            partner = sorted(partners)[0]
            moved.append((rel_removed, partner, sha))
            added.remove(partner)
            removed.remove(rel_removed)
    return {
        "added": sorted(added),
        "removed": sorted(removed),
        "changed_paths": changed,
        "moved": sorted(moved),
        "unchanged_count": unchanged,
    }


class V2SnapshotCsvAuditTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "sandbox"
        self.root.mkdir()
        self.analyst = FileAnalyst(self.root)

    def write(self, rel: str, content: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path


class TestSnapshotDirectory(V2SnapshotCsvAuditTestCase):
    def test_snapshot_structure(self) -> None:
        self.write("a.txt", "hello")
        self.write("sub/b.txt", "world!")
        snap = self.analyst.snapshot_directory()
        self.assertEqual(snap["file_count"], 2)
        self.assertEqual(snap["total_size_bytes"], 11)
        self.assertEqual(snap["files"]["a.txt"]["sha256"], sha_of("hello"))
        self.assertEqual(snap["files"]["a.txt"]["size_bytes"], 5)
        self.assertEqual(len(snap["snapshot_id"]), 64)

    def test_snapshot_id_deterministic(self) -> None:
        self.write("a.txt", "hello")
        first = self.analyst.snapshot_directory()
        second = self.analyst.snapshot_directory()
        self.assertEqual(first["snapshot_id"], second["snapshot_id"])
        self.write("a.txt", "hello!")
        third = self.analyst.snapshot_directory()
        self.assertNotEqual(first["snapshot_id"], third["snapshot_id"])

    def test_snapshot_empty_directory(self) -> None:
        snap = self.analyst.snapshot_directory()
        self.assertEqual(snap["file_count"], 0)
        self.assertEqual(snap["files"], {})


class TestDiffSnapshots(V2SnapshotCsvAuditTestCase):
    def test_add_remove_change_move_unchanged(self) -> None:
        self.write("keep.txt", "keep")
        self.write("change.txt", "before")
        self.write("remove.txt", "gone")
        self.write("move_me.txt", "portable")
        old = self.analyst.snapshot_directory()

        self.write("change.txt", "after!")
        (self.root / "remove.txt").unlink()
        os.rename(self.root / "move_me.txt", self.root / "moved.txt")
        self.write("brand_new.txt", "fresh")
        new = self.analyst.snapshot_directory()

        diff = self.analyst.diff_snapshots(old, new)
        self.assertEqual(diff["added"], ["brand_new.txt"])
        self.assertEqual(diff["removed"], ["remove.txt"])
        self.assertEqual([c["path"] for c in diff["changed"]], ["change.txt"])
        self.assertEqual(diff["changed"][0]["old_sha256"], sha_of("before"))
        self.assertEqual(diff["changed"][0]["new_sha256"], sha_of("after!"))
        self.assertEqual(len(diff["moved"]), 1)
        self.assertEqual(diff["moved"][0]["from_path"], "move_me.txt")
        self.assertEqual(diff["moved"][0]["to_path"], "moved.txt")
        self.assertEqual(diff["unchanged_count"], 1)

    def test_diff_identical_snapshots(self) -> None:
        self.write("a.txt", "x")
        snap = self.analyst.snapshot_directory()
        diff = self.analyst.diff_snapshots(snap, snap)
        self.assertEqual(diff["added"], [])
        self.assertEqual(diff["removed"], [])
        self.assertEqual(diff["changed"], [])
        self.assertEqual(diff["moved"], [])
        self.assertEqual(diff["unchanged_count"], 1)

    def test_move_pairing_deterministic_with_duplicate_hashes(self) -> None:
        old = {
            "files": {
                "b_old.txt": {"size_bytes": 3, "sha256": "aa"},
                "a_old.txt": {"size_bytes": 3, "sha256": "aa"},
            }
        }
        new = {"files": {"z_new.txt": {"size_bytes": 3, "sha256": "aa"}}}
        diff = diff_snapshot_dicts(old, new)
        self.assertEqual(len(diff["moved"]), 1)
        self.assertEqual(diff["moved"][0]["from_path"], "a_old.txt")
        self.assertEqual(diff["moved"][0]["to_path"], "z_new.txt")
        self.assertEqual(diff["removed"], ["b_old.txt"])
        self.assertEqual(diff["added"], [])

    def test_diff_accepts_plain_dicts(self) -> None:
        old = {"files": {"x.txt": {"size_bytes": 1, "sha256": "s1"}}}
        new = {"files": {"x.txt": {"size_bytes": 2, "sha256": "s2"}}}
        diff = self.analyst.diff_snapshots(old, new)
        self.assertEqual(diff["changed_count"], 1)
        self.assertEqual(diff["unchanged_count"], 0)

    def test_diff_invalid_snapshots_raise(self) -> None:
        good = {"files": {}}
        with self.assertRaises(InvalidArgumentError):
            self.analyst.diff_snapshots({"no_files": True}, good)
        with self.assertRaises(InvalidArgumentError):
            self.analyst.diff_snapshots(good, {"files": {"a": {"size_bytes": 1}}})
        with self.assertRaises(InvalidArgumentError):
            self.analyst.diff_snapshots("not a dict", good)  # type: ignore[arg-type]

    def test_randomized_diff_vs_naive_reference(self) -> None:
        rng = random.Random(20261210)
        for trial in range(25):
            with self.subTest(trial=trial):
                workdir = self.root / f"trial{trial}"
                workdir.mkdir()
                contents = {}
                for i in range(rng.randrange(3, 10)):
                    rel = f"f{i}.txt"
                    contents[rel] = f"content-{trial}-{i}-" + "x" * rng.randrange(5)
                for rel, text in contents.items():
                    (workdir / rel).write_text(text, encoding="utf-8")
                analyst = FileAnalyst(workdir)
                old = analyst.snapshot_directory()

                # Random add / remove / modify / move operations.
                current = dict(contents)
                for step in range(rng.randrange(1, 8)):
                    op = rng.choice(["add", "remove", "modify", "move"])
                    if op == "add":
                        rel = f"added{step}.txt"
                        current[rel] = f"new-{trial}-{step}"
                        (workdir / rel).write_text(current[rel], encoding="utf-8")
                    elif op == "remove" and current:
                        rel = rng.choice(sorted(current))
                        (workdir / rel).unlink()
                        del current[rel]
                    elif op == "modify" and current:
                        rel = rng.choice(sorted(current))
                        current[rel] = current[rel] + "-edited"
                        (workdir / rel).write_text(current[rel], encoding="utf-8")
                    elif op == "move" and current:
                        rel = rng.choice(sorted(current))
                        target = f"moved{step}.txt"
                        if target in current:
                            continue
                        os.rename(workdir / rel, workdir / target)
                        current[target] = current.pop(rel)
                new = analyst.snapshot_directory()

                expected = naive_diff(old, new)
                got = analyst.diff_snapshots(old, new)
                self.assertEqual(got["added"], expected["added"])
                self.assertEqual(got["removed"], expected["removed"])
                self.assertEqual(
                    [c["path"] for c in got["changed"]],
                    expected["changed_paths"],
                )
                self.assertEqual(
                    sorted(
                        (m["from_path"], m["to_path"], m["sha256"])
                        for m in got["moved"]
                    ),
                    expected["moved"],
                )
                self.assertEqual(
                    got["unchanged_count"], expected["unchanged_count"]
                )


class TestCompareCsvSchema(V2SnapshotCsvAuditTestCase):
    def test_identical_schema(self) -> None:
        self.write("a.csv", "id,name\n1,alice\n2,bob\n")
        self.write("b.csv", "id,name\n3,carol\n")
        result = self.analyst.compare_csv_schema("a.csv", "b.csv")
        self.assertTrue(result["identical_schema"])
        self.assertEqual(result["added_columns"], [])
        self.assertEqual(result["removed_columns"], [])
        self.assertEqual(result["retyped_columns"], [])
        self.assertEqual(result["row_count_a"], 2)
        self.assertEqual(result["row_count_b"], 1)

    def test_added_and_removed_columns(self) -> None:
        self.write("a.csv", "id,name,age\n1,alice,30\n")
        self.write("b.csv", "id,name,email\n1,alice,a@example.com\n")
        result = self.analyst.compare_csv_schema("a.csv", "b.csv")
        self.assertEqual(result["added_columns"], ["email"])
        self.assertEqual(result["removed_columns"], ["age"])
        self.assertEqual(result["common_columns"], ["id", "name"])
        self.assertFalse(result["identical_schema"])

    def test_retyped_column_integer_to_string(self) -> None:
        self.write("a.csv", "id,score\n1,10\n2,20\n")
        self.write("b.csv", "id,score\n1,high\n2,low\n")
        result = self.analyst.compare_csv_schema("a.csv", "b.csv")
        self.assertEqual(
            result["retyped_columns"],
            [{"column": "score", "type_a": "integer", "type_b": "string"}],
        )
        self.assertFalse(result["identical_schema"])

    def test_retyped_empty_to_integer(self) -> None:
        self.write("a.csv", "id,score\n1,\n2,\n")
        self.write("b.csv", "id,score\n1,5\n2,6\n")
        result = self.analyst.compare_csv_schema("a.csv", "b.csv")
        self.assertEqual(result["retyped_columns"][0]["type_a"], "empty")
        self.assertEqual(result["retyped_columns"][0]["type_b"], "integer")

    def test_reordered_columns_still_identical_schema(self) -> None:
        self.write("a.csv", "id,name\n1,alice\n")
        self.write("b.csv", "name,id\nalice,1\n")
        result = self.analyst.compare_csv_schema("a.csv", "b.csv")
        self.assertTrue(result["identical_schema"])
        self.assertFalse(result["column_order_same"])


class TestAuditReport(V2SnapshotCsvAuditTestCase):
    def build_tree(self) -> None:
        self.write("notes.txt", "alpha beta gamma\n")
        self.write("copy.txt", "alpha beta gamma\n")
        self.write("data.csv", "id,name\n1,alice\n")
        self.write("empty.txt", "")
        (self.root / "photo.txt").write_bytes(PNG_BYTES)
        self.write("sub/big.log", "INFO line\n" * 50)

    def test_audit_counts_and_totals(self) -> None:
        self.build_tree()
        audit = self.analyst.audit_report()
        self.assertEqual(audit["file_count"], 6)
        self.assertEqual(audit["by_extension"][".txt"], 4)
        self.assertEqual(audit["by_extension"][".csv"], 1)
        self.assertEqual(audit["by_type"]["png"], 1)
        self.assertEqual(audit["by_type"]["text"], 4)
        self.assertEqual(audit["empty_file_count"], 1)
        self.assertEqual(audit["empty_files"], ["empty.txt"])
        self.assertGreater(audit["total_size_bytes"], 0)

    def test_audit_largest_files(self) -> None:
        self.build_tree()
        audit = self.analyst.audit_report(largest_n=2)
        self.assertEqual(len(audit["largest_files"]), 2)
        self.assertEqual(audit["largest_files"][0]["path"], "sub/big.log")
        sizes = [f["size_bytes"] for f in audit["largest_files"]]
        self.assertEqual(sizes, sorted(sizes, reverse=True))

    def test_audit_duplicates_summary(self) -> None:
        self.build_tree()
        audit = self.analyst.audit_report()
        self.assertEqual(audit["duplicates"]["group_count"], 1)
        self.assertEqual(audit["duplicates"]["duplicate_file_count"], 2)
        self.assertEqual(
            audit["duplicates"]["total_reclaimable_bytes"],
            len("alpha beta gamma\n".encode()),
        )

    def test_audit_sniff_mismatches(self) -> None:
        self.build_tree()
        audit = self.analyst.audit_report()
        self.assertEqual(audit["sniff_mismatch_count"], 1)
        mismatch = audit["sniff_mismatches"][0]
        self.assertEqual(mismatch["path"], "photo.txt")
        self.assertEqual(mismatch["detected_type"], "png")
        self.assertEqual(mismatch["expected_from_extension"], "text")

    def test_audit_empty_directory(self) -> None:
        audit = self.analyst.audit_report()
        self.assertEqual(audit["file_count"], 0)
        self.assertEqual(audit["largest_files"], [])
        self.assertEqual(audit["sniff_mismatches"], [])

    def test_audit_largest_zero(self) -> None:
        self.build_tree()
        audit = self.analyst.audit_report(largest_n=0)
        self.assertEqual(audit["largest_files"], [])

    def test_audit_markdown_content(self) -> None:
        self.build_tree()
        markdown = self.analyst.audit_report_markdown()
        self.assertIsInstance(markdown, str)
        self.assertIn("# File Audit Report", markdown)
        self.assertIn("## Extension Mismatches", markdown)
        self.assertIn("photo.txt", markdown)
        self.assertIn("## Exact Duplicates", markdown)
        self.assertIn("sub/big.log", markdown)

    def test_audit_json_content(self) -> None:
        self.build_tree()
        payload = self.analyst.audit_report_json()
        self.assertIsInstance(payload, str)
        parsed = json.loads(payload)
        self.assertEqual(parsed["file_count"], 6)
        self.assertEqual(parsed, self.analyst.audit_report())

    def test_audit_renderers_write_nothing(self) -> None:
        self.build_tree()
        before = sorted(
            str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file()
        )
        self.analyst.audit_report_markdown()
        self.analyst.audit_report_json()
        after = sorted(
            str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file()
        )
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
