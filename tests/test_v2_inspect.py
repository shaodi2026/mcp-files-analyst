"""v2 tests: log / Markdown / JSONL inspection and magic-byte sniffing."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mcp_files_analyst import FileAnalyst, sniff_bytes  # noqa: E402
from mcp_files_analyst.sniff import (  # noqa: E402
    detect_magic,
    expected_from_extension,
    looks_like_text,
)

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
ZIP_BYTES = b"PK\x03\x04" + b"\x00" * 32


class V2InspectTestCase(unittest.TestCase):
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

    def write_bytes(self, rel: str, content: bytes) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path


class TestInspectLog(V2InspectTestCase):
    LOG = (
        "2026-12-10 08:00:01 INFO service starting\n"
        "2026-12-10 08:00:02 DEBUG loading config\n"
        "2026-12-10T08:00:03 WARNING cache is cold\n"
        "2026-12-10 08:00:04 ERROR database unreachable\n"
        "2026-12-10 08:00:05 INFO retrying\n"
        "2026-12-10 08:00:06 CRITICAL giving up\n"
        "plain line without level or time\n"
    )

    def test_level_counts_with_aliases(self) -> None:
        self.write("app.log", self.LOG)
        result = self.analyst.inspect_log("app.log")
        self.assertEqual(
            result["level_counts"],
            {"DEBUG": 1, "INFO": 2, "WARN": 1, "ERROR": 1, "FATAL": 1},
        )
        self.assertEqual(result["level_line_count"], 6)
        self.assertEqual(result["line_count"], 7)

    def test_error_lines_have_line_numbers(self) -> None:
        self.write("app.log", self.LOG)
        result = self.analyst.inspect_log("app.log")
        self.assertEqual(result["error_line_count"], 2)
        self.assertEqual(
            [(e["line_number"], e["level"]) for e in result["error_lines"]],
            [(4, "ERROR"), (6, "FATAL")],
        )
        self.assertIn("database unreachable", result["error_lines"][0]["line"])
        self.assertFalse(result["error_lines_truncated"])

    def test_error_lines_capped_but_total_reported(self) -> None:
        self.write("many.log", "".join(f"ERROR failure {i}\n" for i in range(30)))
        result = self.analyst.inspect_log("many.log", max_error_lines=5)
        self.assertEqual(result["error_line_count"], 30)
        self.assertEqual(len(result["error_lines"]), 5)
        self.assertTrue(result["error_lines_truncated"])
        self.assertEqual(result["error_lines"][0]["line_number"], 1)

    def test_zero_max_error_lines(self) -> None:
        self.write("app.log", self.LOG)
        result = self.analyst.inspect_log("app.log", max_error_lines=0)
        self.assertEqual(result["error_lines"], [])
        self.assertEqual(result["error_line_count"], 2)
        self.assertTrue(result["error_lines_truncated"])

    def test_time_range_datetime_and_date_only(self) -> None:
        self.write(
            "app.log",
            "2026-12-09 INFO earlier day\n"
            "2026-12-10 23:59:59 INFO late\n"
            "2026-12-10 00:00:01 INFO early\n",
        )
        result = self.analyst.inspect_log("app.log")
        self.assertEqual(result["time_range"]["first"], "2026-12-09")
        self.assertEqual(result["time_range"]["last"], "2026-12-10 23:59:59")
        self.assertEqual(result["time_range"]["timestamp_count"], 3)

    def test_invalid_timestamp_ignored(self) -> None:
        self.write("app.log", "2026-13-40 25:61:61 INFO bogus clock\n")
        result = self.analyst.inspect_log("app.log")
        self.assertEqual(result["time_range"]["timestamp_count"], 0)
        self.assertIsNone(result["time_range"]["first"])

    def test_no_timestamps(self) -> None:
        self.write("app.log", "INFO one\nINFO two\nINFO three\n")
        result = self.analyst.inspect_log("app.log")
        self.assertEqual(result["time_range"]["timestamp_count"], 0)
        self.assertIsNone(result["time_range"]["last"])

    def test_is_log_heuristic_true(self) -> None:
        self.write("app.log", self.LOG)
        self.assertTrue(self.analyst.inspect_log("app.log")["is_log"])

    def test_is_log_heuristic_false_for_prose(self) -> None:
        self.write(
            "notes.txt",
            "the quick brown fox\njumps over the lazy dog\n" * 5,
        )
        result = self.analyst.inspect_log("notes.txt")
        self.assertFalse(result["is_log"])
        self.assertEqual(result["level_line_count"], 0)

    def test_empty_log(self) -> None:
        self.write("empty.log", "")
        result = self.analyst.inspect_log("empty.log")
        self.assertEqual(result["line_count"], 0)
        self.assertFalse(result["is_log"])
        self.assertEqual(result["error_line_count"], 0)

    def test_case_insensitive_levels(self) -> None:
        self.write("app.log", "info lowercase\nError mixed case\n")
        result = self.analyst.inspect_log("app.log")
        self.assertEqual(result["level_counts"]["INFO"], 1)
        self.assertEqual(result["level_counts"]["ERROR"], 1)


class TestInspectMarkdown(V2InspectTestCase):
    MD = (
        "# Title\n"
        "\n"
        "Intro with [a link](https://example.com/page) and "
        "[local](docs/guide.md).\n"
        "\n"
        "## Section One\n"
        "\n"
        "![diagram](https://cdn.example.com/d.png)\n"
        "![local img](img/pic.png)\n"
        "\n"
        "```python\n"
        "print('hello')\n"
        "# not a heading\n"
        "[not a link](https://ignored.example.com)\n"
        "```\n"
        "\n"
        "### Deep\n"
        "\n"
        "```\n"
        "plain code\n"
        "```\n"
    )

    def test_headings_outline(self) -> None:
        self.write("doc.md", self.MD)
        result = self.analyst.inspect_markdown("doc.md")
        self.assertEqual(
            [(h["level"], h["text"], h["line_number"]) for h in result["headings"]],
            [(1, "Title", 1), (2, "Section One", 5), (3, "Deep", 16)],
        )
        self.assertEqual(result["heading_count"], 3)
        self.assertEqual(result["heading_counts"]["1"], 1)
        self.assertEqual(result["heading_counts"]["2"], 1)
        self.assertEqual(result["heading_counts"]["4"], 0)

    def test_links_and_images(self) -> None:
        self.write("doc.md", self.MD)
        result = self.analyst.inspect_markdown("doc.md")
        self.assertEqual(result["link_count"], 2)
        self.assertEqual(result["external_link_count"], 1)
        self.assertEqual(
            [link["url"] for link in result["links"]],
            ["https://example.com/page", "docs/guide.md"],
        )
        self.assertEqual(result["links"][0]["text"], "a link")
        self.assertEqual(result["image_count"], 2)
        self.assertEqual(result["external_image_count"], 1)
        self.assertEqual(result["images"][0]["alt"], "diagram")

    def test_code_block_languages(self) -> None:
        self.write("doc.md", self.MD)
        result = self.analyst.inspect_markdown("doc.md")
        self.assertEqual(result["code_block_count"], 2)
        self.assertEqual(result["code_languages"], {"(none)": 1, "python": 1})

    def test_counts(self) -> None:
        self.write("doc.md", self.MD)
        result = self.analyst.inspect_markdown("doc.md")
        self.assertEqual(result["char_count"], len(self.MD))
        self.assertEqual(result["line_count"], len(self.MD.splitlines()))
        self.assertGreater(result["word_count"], 10)

    def test_setext_headings(self) -> None:
        self.write("doc.md", "Big Title\n=========\n\nSub Title\n---------\n")
        result = self.analyst.inspect_markdown("doc.md")
        self.assertEqual(
            [(h["level"], h["text"]) for h in result["headings"]],
            [(1, "Big Title"), (2, "Sub Title")],
        )

    def test_thematic_break_is_not_heading(self) -> None:
        self.write("doc.md", "paragraph\n\n---\n\nmore\n")
        result = self.analyst.inspect_markdown("doc.md")
        self.assertEqual(result["heading_count"], 0)

    def test_empty_markdown(self) -> None:
        self.write("doc.md", "")
        result = self.analyst.inspect_markdown("doc.md")
        self.assertEqual(result["heading_count"], 0)
        self.assertEqual(result["link_count"], 0)
        self.assertEqual(result["word_count"], 0)
        self.assertEqual(result["line_count"], 0)

    def test_heading_trailing_hashes_stripped(self) -> None:
        self.write("doc.md", "## Closed Heading ##\n")
        result = self.analyst.inspect_markdown("doc.md")
        self.assertEqual(result["headings"][0]["text"], "Closed Heading")


class TestInspectJsonl(V2InspectTestCase):
    def test_records_keys_and_types(self) -> None:
        self.write(
            "data.jsonl",
            '{"id": 1, "name": "a"}\n'
            '{"id": 2, "extra": true}\n'
            '{"id": 3, "name": "c"}\n'
            "[1, 2, 3]\n"
            '"just a string"\n',
        )
        result = self.analyst.inspect_jsonl("data.jsonl")
        self.assertEqual(result["record_count"], 5)
        self.assertEqual(result["dict_record_count"], 3)
        self.assertEqual(result["key_frequency"]["id"], 3)
        self.assertEqual(result["key_frequency"]["name"], 2)
        self.assertEqual(result["key_frequency"]["extra"], 1)
        self.assertEqual(
            list(result["key_frequency"]), ["id", "name", "extra"]
        )
        self.assertEqual(result["record_type_counts"]["object"], 3)
        self.assertEqual(result["record_type_counts"]["array"], 1)
        self.assertEqual(result["record_type_counts"]["string"], 1)
        self.assertEqual(result["bad_line_count"], 0)

    def test_bad_lines_reported_not_fatal(self) -> None:
        self.write(
            "data.jsonl",
            '{"ok": 1}\n{broken json\n{"ok": 2}\nnot json at all\n',
        )
        result = self.analyst.inspect_jsonl("data.jsonl")
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(result["bad_line_count"], 2)
        self.assertEqual(
            [b["line_number"] for b in result["bad_lines"]], [2, 4]
        )
        self.assertTrue(all(b["error"] for b in result["bad_lines"]))

    def test_bad_lines_capped(self) -> None:
        self.write("data.jsonl", "".join(f"bad {i}\n" for i in range(25)))
        result = self.analyst.inspect_jsonl("data.jsonl", max_bad_lines=3)
        self.assertEqual(result["bad_line_count"], 25)
        self.assertEqual(len(result["bad_lines"]), 3)
        self.assertTrue(result["bad_lines_truncated"])

    def test_blank_lines_counted(self) -> None:
        self.write("data.jsonl", '{"a": 1}\n\n   \n{"a": 2}\n')
        result = self.analyst.inspect_jsonl("data.jsonl")
        self.assertEqual(result["blank_line_count"], 2)
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(result["line_count"], 4)

    def test_empty_jsonl(self) -> None:
        self.write("data.jsonl", "")
        result = self.analyst.inspect_jsonl("data.jsonl")
        self.assertEqual(result["record_count"], 0)
        self.assertEqual(result["key_frequency"], {})
        self.assertEqual(result["distinct_key_count"], 0)

    def test_scalar_record_types(self) -> None:
        self.write("data.jsonl", "42\ntrue\nnull\n3.5\n")
        result = self.analyst.inspect_jsonl("data.jsonl")
        self.assertEqual(result["record_type_counts"]["number"], 2)
        self.assertEqual(result["record_type_counts"]["boolean"], 1)
        self.assertEqual(result["record_type_counts"]["null"], 1)


class TestSniffFileType(V2InspectTestCase):
    def test_png_in_txt_is_mismatch(self) -> None:
        self.write_bytes("photo.txt", PNG_BYTES)
        result = self.analyst.sniff_file_type("photo.txt")
        self.assertEqual(result["detected_type"], "png")
        self.assertEqual(result["expected_from_extension"], "text")
        self.assertTrue(result["mismatch"])
        self.assertTrue(result["extension_mismatch"])
        self.assertEqual(result["magic_hex"], PNG_BYTES[:16].hex())

    def test_png_with_png_extension_ok(self) -> None:
        self.write_bytes("photo.png", PNG_BYTES)
        result = self.analyst.sniff_file_type("photo.png")
        self.assertEqual(result["detected_type"], "png")
        self.assertFalse(result["mismatch"])

    def test_text_in_png_is_mismatch(self) -> None:
        self.write("fake.png", "this is plain text, not an image\n")
        result = self.analyst.sniff_file_type("fake.png")
        self.assertEqual(result["detected_type"], "text")
        self.assertEqual(result["expected_from_extension"], "png")
        self.assertTrue(result["mismatch"])
        self.assertTrue(result["is_text"])

    def test_zip_family_docx_ok(self) -> None:
        self.write_bytes("report.docx", ZIP_BYTES)
        result = self.analyst.sniff_file_type("report.docx")
        self.assertEqual(result["detected_type"], "zip")
        self.assertEqual(result["expected_from_extension"], "zip")
        self.assertFalse(result["mismatch"])

    def test_zip_in_txt_mismatch(self) -> None:
        self.write_bytes("archive.txt", ZIP_BYTES)
        result = self.analyst.sniff_file_type("archive.txt")
        self.assertTrue(result["mismatch"])

    def test_empty_file_no_mismatch(self) -> None:
        self.write_bytes("empty.png", b"")
        result = self.analyst.sniff_file_type("empty.png")
        self.assertEqual(result["detected_type"], "empty")
        self.assertFalse(result["mismatch"])
        self.assertEqual(result["magic_hex"], "")

    def test_unknown_binary_unknown_extension(self) -> None:
        self.write_bytes("blob.bin", b"\x00\x01\x02\x03\xff\xfe\xfd\x00")
        result = self.analyst.sniff_file_type("blob.bin")
        self.assertEqual(result["detected_type"], "unknown")
        self.assertIsNone(result["expected_from_extension"])
        self.assertFalse(result["mismatch"])

    def test_tar_ustar_at_257(self) -> None:
        payload = bytearray(512)
        payload[257:262] = b"ustar"
        self.write_bytes("bundle.tar", bytes(payload))
        result = self.analyst.sniff_file_type("bundle.tar")
        self.assertEqual(result["detected_type"], "tar")
        self.assertFalse(result["mismatch"])

    def test_webp_and_wav_riff(self) -> None:
        self.write_bytes("img.webp", b"RIFF\x10\x00\x00\x00WEBP" + b"\x00" * 8)
        self.write_bytes("snd.wav", b"RIFF\x10\x00\x00\x00WAVE" + b"\x00" * 8)
        self.assertEqual(
            self.analyst.sniff_file_type("img.webp")["detected_type"], "webp"
        )
        self.assertEqual(
            self.analyst.sniff_file_type("snd.wav")["detected_type"], "wav"
        )

    def test_magic_table_direct(self) -> None:
        cases = {
            "jpeg": b"\xff\xd8\xff\xe0" + b"\x00" * 8,
            "gif": b"GIF89a" + b"\x00" * 8,
            "pdf": b"%PDF-1.7\n",
            "gzip": b"\x1f\x8b\x08\x00",
            "sqlite": b"SQLite format 3\x00" + b"\x00" * 8,
            "elf": b"\x7fELF\x02\x01\x01\x00",
            "mp3": b"ID3\x03\x00\x00\x00",
            "bmp": b"BM" + b"\x00" * 24,
        }
        for expected, payload in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(detect_magic(payload), expected)

    def test_mp3_frame_sync(self) -> None:
        self.assertEqual(detect_magic(b"\xff\xfb\x90\x00" + b"\x00" * 8), "mp3")

    def test_expected_from_extension_map(self) -> None:
        self.assertEqual(expected_from_extension(".JPG"), "jpeg")
        self.assertEqual(expected_from_extension("xlsx"), "zip")
        self.assertEqual(expected_from_extension("md"), "text")
        self.assertEqual(expected_from_extension("db"), "sqlite")
        self.assertIsNone(expected_from_extension("xyzzy"))
        self.assertIsNone(expected_from_extension(""))

    def test_looks_like_text(self) -> None:
        self.assertTrue(looks_like_text(b"hello world\n"))
        self.assertTrue(looks_like_text(b""))
        self.assertFalse(looks_like_text(b"a\x00b"))

    def test_sniff_bytes_pure(self) -> None:
        result = sniff_bytes(PNG_BYTES, "txt")
        self.assertEqual(result["detected_type"], "png")
        self.assertTrue(result["mismatch"])
        self.assertEqual(result["sampled_bytes"], len(PNG_BYTES))


if __name__ == "__main__":
    unittest.main()
