"""v2 tests: content search and near-duplicate detection.

Includes randomized brute-force reference checks: shingle Jaccard is
compared against an independently written set-based reference, and
search results against a naive line scan, over seeded random corpora.
"""

from __future__ import annotations

import random
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_files_analyst import (  # noqa: E402
    FileAnalyst,
    InvalidArgumentError,
    jaccard_similarity,
    word_shingles,
)

VOCAB = [
    "alpha", "beta", "gamma", "delta", "omega", "kappa", "sigma",
    "theta", "lambda", "zeta", "vector", "matrix", "signal", "noise",
    "harbor", "meadow", "cinder", "velvet", "orbit", "piston",
]


def ref_shingles(text: str, k: int) -> set[tuple[str, ...]]:
    """Independent brute-force shingle reference."""
    tokens = re.findall(r"[A-Za-z0-9_]+", text.lower())
    if len(tokens) == 0:
        return set()
    if len(tokens) < k:
        return {tuple(tokens)}
    result = set()
    for i in range(len(tokens) - k + 1):
        window = []
        for j in range(k):
            window.append(tokens[i + j])
        result.add(tuple(window))
    return result


def ref_jaccard(a: set, b: set) -> float:
    """Independent brute-force Jaccard reference."""
    if len(a) == 0 and len(b) == 0:
        return 1.0
    if len(a) == 0 or len(b) == 0:
        return 0.0
    inter = 0
    for item in a:
        if item in b:
            inter += 1
    union = len(a) + len(b) - inter
    return inter / union


class V2SearchNearTestCase(unittest.TestCase):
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


class TestShingleHelpers(V2SearchNearTestCase):
    def test_basic_shingles(self) -> None:
        self.assertEqual(
            word_shingles("a b c d", 2),
            {("a", "b"), ("b", "c"), ("c", "d")},
        )

    def test_shingles_lowercase_and_punctuation(self) -> None:
        self.assertEqual(
            word_shingles("Hello, WORLD! hello", 2),
            {("hello", "world"), ("world", "hello")},
        )

    def test_short_document_single_shingle(self) -> None:
        self.assertEqual(word_shingles("only two", 3), {("only", "two")})
        self.assertEqual(word_shingles("one", 5), {("one",)})

    def test_empty_document_no_shingles(self) -> None:
        self.assertEqual(word_shingles("", 3), set())
        self.assertEqual(word_shingles("!!! ???", 3), set())

    def test_shingle_size_one(self) -> None:
        self.assertEqual(
            word_shingles("a b a c", 1), {("a",), ("b",), ("c",)}
        )

    def test_invalid_k_raises(self) -> None:
        with self.assertRaises(ValueError):
            word_shingles("a b c", 0)

    def test_jaccard_known_values(self) -> None:
        self.assertEqual(jaccard_similarity(set(), set()), 1.0)
        self.assertEqual(jaccard_similarity({("a",)}, set()), 0.0)
        self.assertEqual(jaccard_similarity({("a",)}, {("a",)}), 1.0)
        self.assertAlmostEqual(
            jaccard_similarity({("a",), ("b",)}, {("b",), ("c",)}), 1 / 3
        )

    def test_randomized_shingles_vs_brute_force(self) -> None:
        rng = random.Random(20261210)
        for trial in range(300):
            length = rng.randrange(0, 30)
            tokens = [rng.choice(VOCAB) for _ in range(length)]
            separators = [rng.choice([" ", "  ", ", ", ". ", "\n"]) for _ in tokens]
            text = "".join(t + s for t, s in zip(tokens, separators))
            if rng.random() < 0.3:
                text = text.upper()
            k = rng.randrange(1, 5)
            with self.subTest(trial=trial, k=k):
                self.assertEqual(word_shingles(text, k), ref_shingles(text, k))

    def test_randomized_jaccard_vs_brute_force(self) -> None:
        rng = random.Random(987654)
        for trial in range(300):
            text_a = " ".join(rng.choice(VOCAB) for _ in range(rng.randrange(0, 25)))
            text_b = " ".join(rng.choice(VOCAB) for _ in range(rng.randrange(0, 25)))
            k = rng.randrange(1, 5)
            shingles_a = word_shingles(text_a, k)
            shingles_b = word_shingles(text_b, k)
            with self.subTest(trial=trial, k=k):
                self.assertAlmostEqual(
                    jaccard_similarity(shingles_a, shingles_b),
                    ref_jaccard(ref_shingles(text_a, k), ref_shingles(text_b, k)),
                )


class TestFindNearDuplicates(V2SearchNearTestCase):
    def test_near_duplicate_pair_found(self) -> None:
        base = "the quick brown fox jumps over the lazy dog near the river bank"
        self.write("a.txt", base)
        self.write("b.txt", base.replace("river", "stream"))
        self.write("c.txt", "completely unrelated content about cooking recipes")
        result = self.analyst.find_near_duplicates(threshold=0.5)
        self.assertEqual(result["pair_count"], 1)
        pair = result["pairs"][0]
        self.assertEqual((pair["file_a"], pair["file_b"]), ("a.txt", "b.txt"))
        self.assertGreaterEqual(pair["similarity"], 0.5)
        self.assertLess(pair["similarity"], 1.0)

    def test_identical_files_similarity_one(self) -> None:
        self.write("a.txt", "same words here repeated same words")
        self.write("b.txt", "same words here repeated same words")
        result = self.analyst.find_near_duplicates(threshold=0.9)
        self.assertEqual(result["pair_count"], 1)
        self.assertEqual(result["pairs"][0]["similarity"], 1.0)

    def test_short_documents(self) -> None:
        self.write("a.txt", "tiny doc")
        self.write("b.txt", "tiny doc")
        self.write("c.txt", "other words")
        result = self.analyst.find_near_duplicates(threshold=0.8, shingle_size=3)
        self.assertEqual(result["pair_count"], 1)
        self.assertEqual(result["pairs"][0]["file_a"], "a.txt")

    def test_threshold_one_only_identical(self) -> None:
        self.write("a.txt", "alpha beta gamma delta epsilon zeta")
        self.write("b.txt", "alpha beta gamma delta epsilon eta")
        result = self.analyst.find_near_duplicates(threshold=1.0)
        self.assertEqual(result["pair_count"], 0)

    def test_binary_files_skipped(self) -> None:
        (self.root / "blob.bin").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
        self.write("a.txt", "alpha beta gamma delta")
        self.write("b.txt", "alpha beta gamma delta")
        result = self.analyst.find_near_duplicates(threshold=0.8)
        self.assertEqual(result["files_skipped_binary"], 1)
        self.assertEqual(result["file_count"], 2)

    def test_randomized_pairs_vs_naive_reference(self) -> None:
        rng = random.Random(424242)
        docs: dict[str, str] = {}
        for i in range(14):
            length = rng.randrange(0, 40)
            docs[f"doc{i:02d}.txt"] = " ".join(
                rng.choice(VOCAB) for _ in range(length)
            )
        # Plant a near-duplicate of doc00 with two token swaps.
        tokens = docs["doc00.txt"].split()
        if len(tokens) >= 6:
            tokens[1] = "swapped"
            tokens[-1] = "changed"
            docs["doc01.txt"] = " ".join(tokens)
        for rel, text in docs.items():
            self.write(rel, text)

        for threshold, k in [(0.3, 2), (0.5, 3), (0.8, 3), (0.0, 2), (1.0, 2)]:
            with self.subTest(threshold=threshold, k=k):
                expected = []
                names = sorted(docs)
                for i, name_a in enumerate(names):
                    for name_b in names[i + 1:]:
                        sim = ref_jaccard(
                            ref_shingles(docs[name_a], k),
                            ref_shingles(docs[name_b], k),
                        )
                        if sim >= threshold:
                            expected.append((name_a, name_b, sim))
                result = self.analyst.find_near_duplicates(
                    threshold=threshold, shingle_size=k
                )
                got = [
                    (p["file_a"], p["file_b"], p["similarity"])
                    for p in result["pairs"]
                ]
                self.assertEqual(len(got), len(expected))
                for (ga, gb, gs), (ea, eb, es) in zip(
                    sorted(got), sorted(expected)
                ):
                    self.assertEqual((ga, gb), (ea, eb))
                    self.assertAlmostEqual(gs, es)


class TestSearchContent(V2SearchNearTestCase):
    def build_tree(self) -> None:
        self.write("a.txt", "alpha one\nbeta two\nalpha three\n")
        self.write("sub/b.txt", "gamma\nalpha beta\ndelta\n")
        self.write("c.log", "INFO start\nERROR alpha failed\nINFO done\n")
        (self.root / "img.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00alpha\x00")

    def test_literal_search(self) -> None:
        self.build_tree()
        result = self.analyst.search_content("alpha")
        self.assertEqual(result["total_matches"], 4)
        self.assertEqual(result["match_count"], 4)
        self.assertFalse(result["truncated"])
        locations = {(m["path"], m["line_number"]) for m in result["matches"]}
        self.assertEqual(
            locations,
            {("a.txt", 1), ("a.txt", 3), ("sub/b.txt", 2), ("c.log", 2)},
        )
        self.assertEqual(result["files_skipped_binary"], 1)

    def test_search_single_file(self) -> None:
        self.build_tree()
        result = self.analyst.search_content("alpha", path="a.txt")
        self.assertEqual(result["total_matches"], 2)
        self.assertEqual(result["files_searched"], 1)

    def test_search_subdirectory(self) -> None:
        self.build_tree()
        result = self.analyst.search_content("alpha", path="sub")
        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["matches"][0]["path"], "sub/b.txt")

    def test_regex_search(self) -> None:
        self.build_tree()
        result = self.analyst.search_content(r"^alpha \w+$", regex=True)
        # "alpha one", "alpha three" (a.txt) and "alpha beta" (sub/b.txt)
        self.assertEqual(result["total_matches"], 3)

    def test_ignore_case(self) -> None:
        self.build_tree()
        sensitive = self.analyst.search_content("ALPHA")
        self.assertEqual(sensitive["total_matches"], 0)
        insensitive = self.analyst.search_content("ALPHA", ignore_case=True)
        self.assertEqual(insensitive["total_matches"], 4)

    def test_regex_ignore_case(self) -> None:
        self.build_tree()
        result = self.analyst.search_content(
            r"^error", regex=True, ignore_case=True
        )
        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["matches"][0]["line"], "ERROR alpha failed")

    def test_context_lines(self) -> None:
        self.build_tree()
        result = self.analyst.search_content(
            "beta two", path="a.txt", context_lines=1
        )
        self.assertEqual(result["match_count"], 1)
        match = result["matches"][0]
        self.assertEqual(match["context_before"], ["alpha one"])
        self.assertEqual(match["context_after"], ["alpha three"])

    def test_context_clamped_at_file_edges(self) -> None:
        self.build_tree()
        result = self.analyst.search_content(
            "gamma", path="sub/b.txt", context_lines=5
        )
        match = result["matches"][0]
        self.assertEqual(match["context_before"], [])
        self.assertEqual(match["context_after"], ["alpha beta", "delta"])

    def test_max_matches_truncation(self) -> None:
        self.build_tree()
        result = self.analyst.search_content("alpha", max_matches=2)
        self.assertEqual(result["match_count"], 2)
        self.assertEqual(result["total_matches"], 4)
        self.assertTrue(result["truncated"])

    def test_no_matches(self) -> None:
        self.build_tree()
        result = self.analyst.search_content("nonexistent-token")
        self.assertEqual(result["total_matches"], 0)
        self.assertEqual(result["matches"], [])
        self.assertFalse(result["truncated"])

    def test_invalid_regex_raises(self) -> None:
        self.build_tree()
        with self.assertRaises(InvalidArgumentError):
            self.analyst.search_content("[unclosed", regex=True)

    def test_randomized_search_vs_naive_reference(self) -> None:
        rng = random.Random(13579)
        files: dict[str, list[str]] = {}
        for i in range(8):
            lines = []
            for _ in range(rng.randrange(0, 20)):
                words = [rng.choice(VOCAB) for _ in range(rng.randrange(1, 6))]
                line = " ".join(words)
                if rng.random() < 0.25:
                    line = line.upper()
                if rng.random() < 0.15:
                    line = f"ERR-{rng.randrange(100)} " + line
                lines.append(line)
            files[f"f{i}.txt"] = lines
            self.write(f"f{i}.txt", "\n".join(lines) + ("\n" if lines else ""))

        def naive(pattern: str, regex: bool, ignore_case: bool):
            found = []
            for rel in sorted(files):
                for number, line in enumerate(files[rel], start=1):
                    if regex:
                        flags = re.IGNORECASE if ignore_case else 0
                        hit = re.search(pattern, line, flags) is not None
                    elif ignore_case:
                        hit = pattern.casefold() in line.casefold()
                    else:
                        hit = pattern in line
                    if hit:
                        found.append((rel, number, line))
            return found

        cases = [
            ("alpha", False, False),
            ("ALPHA", False, True),
            ("beta gamma", False, False),
            (r"^ERR-\d+", True, False),
            (r"sigma|theta", True, True),
            (r"\b\w{5}\b", True, False),
        ]
        for pattern, regex, ignore_case in cases:
            with self.subTest(pattern=pattern, regex=regex, ic=ignore_case):
                expected = naive(pattern, regex, ignore_case)
                result = self.analyst.search_content(
                    pattern,
                    regex=regex,
                    ignore_case=ignore_case,
                    max_matches=10000,
                )
                got = [
                    (m["path"], m["line_number"], m["line"])
                    for m in result["matches"]
                ]
                self.assertEqual(got, expected)
                self.assertEqual(result["total_matches"], len(expected))


if __name__ == "__main__":
    unittest.main()
