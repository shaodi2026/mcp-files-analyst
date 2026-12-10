"""Core read-only, sandboxed file analysis.

Security model
--------------
* Every public method resolves its path argument through
  :meth:`FileAnalyst._resolve`, which joins relative paths onto the
  sandbox root, resolves ``.`` / ``..`` / symlinks with
  :meth:`pathlib.Path.resolve`, and then requires the result to be
  inside the resolved root (``Path.is_relative_to``).
* Absolute paths outside the root, ``../`` traversals, and symlinks
  pointing outside the root therefore all raise
  :class:`~mcp_files_analyst.errors.SandboxViolationError`.
* The library exposes no write, delete, rename, or execute operation.
  Files are only opened in binary read mode (``"rb"``) or text read
  mode (``"r"``).
"""

from __future__ import annotations

import codecs
import csv
import hashlib
import io
import json
import os
import re
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import (
    InvalidArgumentError,
    NotADirectoryErrorAnalyst,
    NotAFileErrorAnalyst,
    PathNotFoundAnalystError,
    SandboxViolationError,
    UnsupportedFormatError,
)
from .sniff import sniff_bytes
from .textkit import (
    canonical_snapshot_id,
    compare_schema_dicts,
    compile_search_matcher,
    diff_snapshot_dicts,
    jaccard_similarity,
    near_duplicate_pairs,
    parse_jsonl_lines,
    parse_log_lines,
    parse_markdown,
    render_audit_json,
    render_audit_markdown,
    search_lines,
    word_shingles,
)

__all__ = ["FileAnalyst", "word_shingles", "jaccard_similarity"]

_CHUNK_SIZE = 65536
_WORD_RE = re.compile(r"[A-Za-z0-9_]+")


def _iso_mtime(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def _detect_encoding(sample: bytes) -> str:
    """Best-effort encoding detection for a byte sample."""
    if sample.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if sample.startswith(codecs.BOM_UTF16_LE) or sample.startswith(
        codecs.BOM_UTF16_BE
    ):
        return "utf-16"
    if b"\x00" in sample:
        return "binary"
    try:
        sample.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        sample.decode("gb18030")
        return "gb18030"
    except UnicodeDecodeError:
        return "latin-1"


class FileAnalyst:
    """Read-only file analyst confined to a sandbox root directory."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        root_path = Path(root).expanduser().resolve()
        if not root_path.exists():
            raise PathNotFoundAnalystError(f"Sandbox root does not exist: {root}")
        if not root_path.is_dir():
            raise NotADirectoryErrorAnalyst(f"Sandbox root is not a directory: {root}")
        self._root = root_path

    @property
    def root(self) -> Path:
        return self._root

    # ------------------------------------------------------------------
    # Sandbox
    # ------------------------------------------------------------------
    def _resolve(self, path: str | os.PathLike[str] = ".") -> Path:
        """Resolve *path* inside the sandbox or raise SandboxViolationError."""
        raw = Path(path)
        candidate = raw if raw.is_absolute() else (self._root / raw)
        resolved = candidate.resolve()
        if resolved != self._root and not resolved.is_relative_to(self._root):
            raise SandboxViolationError(
                f"Path escapes sandbox root: {path!r}"
            )
        return resolved

    def _relative(self, resolved: Path) -> str:
        rel = resolved.relative_to(self._root)
        return rel.as_posix() if str(rel) != "." else "."

    def _require_file(self, path: str | os.PathLike[str]) -> Path:
        resolved = self._resolve(path)
        if not resolved.exists():
            raise PathNotFoundAnalystError(f"Path does not exist: {path!r}")
        if not resolved.is_file():
            raise NotAFileErrorAnalyst(f"Path is not a file: {path!r}")
        return resolved

    def _require_dir(self, path: str | os.PathLike[str]) -> Path:
        resolved = self._resolve(path)
        if not resolved.exists():
            raise PathNotFoundAnalystError(f"Path does not exist: {path!r}")
        if not resolved.is_dir():
            raise NotADirectoryErrorAnalyst(f"Path is not a directory: {path!r}")
        return resolved

    # ------------------------------------------------------------------
    # Directory scan
    # ------------------------------------------------------------------
    def scan_directory(
        self,
        path: str | os.PathLike[str] = ".",
        max_depth: int | None = None,
        max_files: int | None = None,
        include_hidden: bool = False,
    ) -> dict[str, Any]:
        """Recursively list files under *path* (inside the sandbox).

        Depth is counted relative to the scanned directory: a file
        directly inside it has depth 1, a file in a subdirectory has
        depth 2, and so on. ``max_depth`` and ``max_files`` cap the
        traversal; results are sorted by relative path for determinism.
        Symlinks that escape the sandbox are skipped and reported in
        ``skipped_escapes``.
        """
        if max_depth is not None and max_depth < 0:
            raise InvalidArgumentError("max_depth must be >= 0 or None")
        if max_files is not None and max_files < 0:
            raise InvalidArgumentError("max_files must be >= 0 or None")
        base = self._require_dir(path)

        files: list[dict[str, Any]] = []
        skipped_escapes: list[str] = []

        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            current = Path(dirpath)
            # Prune / sort directory names for deterministic traversal.
            kept_dirs: list[str] = []
            for name in sorted(dirnames):
                if not include_hidden and name.startswith("."):
                    continue
                child = current / name
                # os.walk with followlinks=False still lists symlinked
                # dirs in dirnames but does not descend into them; we
                # must also guard against a symlinked dir that would
                # escape if it were followed.
                if child.is_symlink():
                    try:
                        self._resolve(child)
                    except SandboxViolationError:
                        skipped_escapes.append(
                            self._safe_relative(child)
                        )
                        continue
                kept_dirs.append(name)
            dirnames[:] = kept_dirs

            depth_here = len(current.relative_to(base).parts) if current != base else 0
            if max_depth is not None and depth_here >= max_depth:
                dirnames[:] = []

            for name in sorted(filenames):
                if not include_hidden and name.startswith("."):
                    continue
                fpath = current / name
                depth = depth_here + 1
                if max_depth is not None and depth > max_depth:
                    continue
                # Symlink escape guard for individual files.
                try:
                    resolved = self._resolve(fpath)
                except SandboxViolationError:
                    skipped_escapes.append(self._safe_relative(fpath))
                    continue
                if not resolved.is_file():
                    continue
                stat = resolved.stat()
                files.append(
                    {
                        "path": self._relative(resolved),
                        "name": resolved.name,
                        "extension": resolved.suffix.lower(),
                        "size_bytes": stat.st_size,
                        "modified_time": _iso_mtime(stat.st_mtime),
                        "depth": depth,
                    }
                )
                if max_files is not None and len(files) >= max_files:
                    files.sort(key=lambda item: item["path"])
                    return {
                        "root": self._relative(base),
                        "file_count": len(files),
                        "total_size_bytes": sum(f["size_bytes"] for f in files),
                        "files": files,
                        "skipped_escapes": sorted(skipped_escapes),
                        "truncated": True,
                    }

        files.sort(key=lambda item: item["path"])
        return {
            "root": self._relative(base),
            "file_count": len(files),
            "total_size_bytes": sum(f["size_bytes"] for f in files),
            "files": files,
            "skipped_escapes": sorted(skipped_escapes),
            "truncated": False,
        }

    def _safe_relative(self, path: Path) -> str:
        try:
            return path.relative_to(self._root).as_posix()
        except ValueError:
            return str(path)

    # ------------------------------------------------------------------
    # Text inspection
    # ------------------------------------------------------------------
    def inspect_text(
        self,
        path: str | os.PathLike[str],
        preview_lines: int = 3,
    ) -> dict[str, Any]:
        """Inspect a text file: encoding, line count, head/tail preview."""
        if preview_lines < 0:
            raise InvalidArgumentError("preview_lines must be >= 0")
        resolved = self._require_file(path)
        stat = resolved.stat()

        with resolved.open("rb") as fh:
            sample = fh.read(8192)
        encoding = _detect_encoding(sample)
        is_binary = encoding == "binary"

        if is_binary:
            return {
                "path": self._relative(resolved),
                "size_bytes": stat.st_size,
                "encoding": encoding,
                "is_binary": True,
                "line_count": 0,
                "first_lines": [],
                "last_lines": [],
            }

        decode_encoding = "utf-8" if encoding == "utf-8-sig" else encoding
        first: list[str] = []
        last: deque[str] = deque(maxlen=preview_lines)
        line_count = 0
        with resolved.open("r", encoding=decode_encoding, errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.rstrip("\r\n")
                line_count += 1
                if len(first) < preview_lines:
                    first.append(line)
                if preview_lines > 0:
                    last.append(line)

        # Avoid duplicating lines when the file is shorter than 2*N:
        # last_lines is still the true tail; callers can compare counts.
        return {
            "path": self._relative(resolved),
            "size_bytes": stat.st_size,
            "encoding": encoding,
            "is_binary": False,
            "line_count": line_count,
            "first_lines": first,
            "last_lines": list(last),
        }

    # ------------------------------------------------------------------
    # CSV inspection
    # ------------------------------------------------------------------
    def inspect_csv(
        self,
        path: str | os.PathLike[str],
        delimiter: str | None = None,
    ) -> dict[str, Any]:
        """Inspect a CSV file: columns, row count, per-column statistics."""
        resolved = self._require_file(path)
        with resolved.open("rb") as fh:
            sample = fh.read(8192)
        encoding = _detect_encoding(sample)
        if encoding == "binary":
            raise UnsupportedFormatError(f"File appears to be binary: {path!r}")
        decode_encoding = "utf-8" if encoding == "utf-8-sig" else encoding

        with resolved.open(
            "r", encoding=decode_encoding, errors="replace", newline=""
        ) as fh:
            if delimiter is None:
                peek = fh.read(8192)
                fh.seek(0)
                try:
                    dialect = csv.Sniffer().sniff(peek, delimiters=",;\t|")
                    delimiter = dialect.delimiter
                except csv.Error:
                    delimiter = ","
            reader = csv.DictReader(fh, delimiter=delimiter)
            if reader.fieldnames is None:
                return {
                    "path": self._relative(resolved),
                    "columns": [],
                    "row_count": 0,
                    "column_stats": {},
                }
            columns = [c for c in reader.fieldnames if c is not None]
            raw_rows: list[dict[str, Any]] = list(reader)

        column_stats: dict[str, Any] = {}
        for col in columns:
            values: list[str] = []
            null_count = 0
            for row in raw_rows:
                value = row.get(col)
                if value is None or value.strip() == "":
                    null_count += 1
                else:
                    values.append(value.strip())
            column_stats[col] = _column_stats(values, null_count)

        return {
            "path": self._relative(resolved),
            "columns": columns,
            "row_count": len(raw_rows),
            "column_stats": column_stats,
        }

    # ------------------------------------------------------------------
    # JSON inspection
    # ------------------------------------------------------------------
    def inspect_json(
        self,
        path: str | os.PathLike[str],
        max_key_paths: int = 200,
    ) -> dict[str, Any]:
        """Inspect a JSON file: top-level structure, key paths, depth."""
        if max_key_paths < 0:
            raise InvalidArgumentError("max_key_paths must be >= 0")
        resolved = self._require_file(path)
        try:
            with resolved.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise UnsupportedFormatError(f"Invalid JSON in {path!r}: {exc}") from exc

        key_paths: set[str] = set()
        counts = {"objects": 0, "arrays": 0, "scalars": 0}

        def walk(node: Any, prefix: str, depth: int) -> int:
            max_depth = depth
            if isinstance(node, dict):
                counts["objects"] += 1
                for key in sorted(node.keys(), key=str):
                    child_prefix = f"{prefix}.{key}" if prefix else str(key)
                    key_paths.add(child_prefix)
                    max_depth = max(max_depth, walk(node[key], child_prefix, depth + 1))
            elif isinstance(node, list):
                counts["arrays"] += 1
                for item in node:
                    child_prefix = f"{prefix}[]" if prefix else "[]"
                    if isinstance(item, (dict, list)):
                        key_paths.add(child_prefix)
                    max_depth = max(max_depth, walk(item, child_prefix, depth + 1))
            else:
                counts["scalars"] += 1
            return max_depth

        max_depth = walk(data, "", 0)

        result: dict[str, Any] = {
            "path": self._relative(resolved),
            "top_level_type": _json_type_name(data),
            "max_depth": max_depth,
            "key_paths": sorted(key_paths)[:max_key_paths],
            "key_path_count": len(key_paths),
            "counts": counts,
        }
        if isinstance(data, dict):
            result["top_level_keys"] = sorted(str(k) for k in data.keys())
        elif isinstance(data, list):
            result["length"] = len(data)
            result["element_types"] = sorted({_json_type_name(v) for v in data})
        return result

    # ------------------------------------------------------------------
    # Duplicate detection
    # ------------------------------------------------------------------
    def find_duplicates(
        self,
        path: str | os.PathLike[str] = ".",
        min_size_bytes: int = 1,
    ) -> dict[str, Any]:
        """Find duplicate files by size grouping, then SHA-256 hashing."""
        if min_size_bytes < 0:
            raise InvalidArgumentError("min_size_bytes must be >= 0")
        scan = self.scan_directory(path)
        by_size: dict[int, list[str]] = {}
        for entry in scan["files"]:
            if entry["size_bytes"] < min_size_bytes:
                continue
            by_size.setdefault(entry["size_bytes"], []).append(entry["path"])

        groups: list[dict[str, Any]] = []
        total_reclaimable = 0
        for size, paths in sorted(by_size.items()):
            if len(paths) < 2:
                continue
            by_hash: dict[str, list[str]] = {}
            for rel in paths:
                digest = self._sha256(self._require_file(rel))
                by_hash.setdefault(digest, []).append(rel)
            for digest, dup_paths in sorted(by_hash.items()):
                if len(dup_paths) < 2:
                    continue
                reclaimable = size * (len(dup_paths) - 1)
                total_reclaimable += reclaimable
                groups.append(
                    {
                        "sha256": digest,
                        "size_bytes": size,
                        "count": len(dup_paths),
                        "files": sorted(dup_paths),
                        "reclaimable_bytes": reclaimable,
                    }
                )

        groups.sort(key=lambda g: (-g["reclaimable_bytes"], g["files"][0]))
        return {
            "root": scan["root"],
            "duplicate_groups": groups,
            "group_count": len(groups),
            "duplicate_file_count": sum(g["count"] for g in groups),
            "total_reclaimable_bytes": total_reclaimable,
        }

    @staticmethod
    def _sha256(path: Path) -> str:
        hasher = hashlib.sha256()
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()

    # ------------------------------------------------------------------
    # Streaming statistics
    # ------------------------------------------------------------------
    def stream_stats(
        self,
        path: str | os.PathLike[str],
        top_n: int = 10,
    ) -> dict[str, Any]:
        """Stream a file in chunks: bytes, lines, and top word frequencies.

        The file is never loaded whole: bytes are read in 64 KiB chunks,
        decoded with an incremental UTF-8 decoder, and word tokens that
        straddle a chunk boundary are carried over in a small buffer.
        Words are ``[A-Za-z0-9_]+`` tokens, lower-cased.
        """
        if top_n < 0:
            raise InvalidArgumentError("top_n must be >= 0")
        resolved = self._require_file(path)

        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        counter: Counter[str] = Counter()
        byte_count = 0
        newline_count = 0
        last_byte_was_newline = True
        buffer = ""

        def feed(text: str, final: bool = False) -> None:
            nonlocal buffer
            buffer += text
            if not buffer:
                return
            if final:
                for match in _WORD_RE.finditer(buffer):
                    counter[match.group(0).lower()] += 1
                buffer = ""
                return
            # Hold back a trailing partial token (chunk may end mid-word).
            hold_from = len(buffer)
            if buffer and (buffer[-1].isalnum() or buffer[-1] == "_"):
                match = re.search(r"[A-Za-z0-9_]+$", buffer)
                if match:
                    hold_from = match.start()
            for match in _WORD_RE.finditer(buffer[:hold_from]):
                counter[match.group(0).lower()] += 1
            buffer = buffer[hold_from:]

        with resolved.open("rb") as fh:
            while True:
                chunk = fh.read(_CHUNK_SIZE)
                if not chunk:
                    break
                byte_count += len(chunk)
                newline_count += chunk.count(b"\n")
                last_byte_was_newline = chunk.endswith(b"\n")
                feed(decoder.decode(chunk))
        feed(decoder.decode(b"", final=True), final=True)

        if byte_count == 0:
            line_count = 0
        else:
            line_count = newline_count if last_byte_was_newline else newline_count + 1

        top_words = [
            {"word": word, "count": count}
            for word, count in sorted(
                counter.items(), key=lambda kv: (-kv[1], kv[0])
            )[:top_n]
        ]
        return {
            "path": self._relative(resolved),
            "byte_count": byte_count,
            "line_count": line_count,
            "word_count": sum(counter.values()),
            "unique_word_count": len(counter),
            "top_words": top_words,
        }


    # ------------------------------------------------------------------
    # Shared v2 helpers
    # ------------------------------------------------------------------
    def _read_text(self, path: str | os.PathLike[str]) -> tuple[Path, str, str]:
        """Read a sandboxed text file, returning (resolved, text, encoding).

        Binary files raise :class:`UnsupportedFormatError`, matching
        the behaviour of :meth:`inspect_csv`.
        """
        resolved = self._require_file(path)
        with resolved.open("rb") as fh:
            sample = fh.read(8192)
        encoding = _detect_encoding(sample)
        if encoding == "binary":
            raise UnsupportedFormatError(
                f"File appears to be binary: {path!r}"
            )
        decode_encoding = "utf-8" if encoding == "utf-8-sig" else encoding
        text = resolved.read_text(encoding=decode_encoding, errors="replace")
        return resolved, text, encoding

    def _read_lines(self, path: str | os.PathLike[str]) -> tuple[Path, list[str]]:
        resolved, text, _encoding = self._read_text(path)
        return resolved, text.splitlines()

    def _candidate_files(
        self, path: str | os.PathLike[str] = "."
    ) -> list[Path]:
        """Resolved files for *path*: itself if a file, else a scan.

        The returned paths are sorted by sandbox-relative path so
        every multi-file operation is deterministic.
        """
        resolved = self._resolve(path)
        if not resolved.exists():
            raise PathNotFoundAnalystError(f"Path does not exist: {path!r}")
        if resolved.is_file():
            return [resolved]
        if not resolved.is_dir():
            raise NotAFileErrorAnalyst(f"Path is not a file: {path!r}")
        scan = self.scan_directory(path)
        return [self._require_file(entry["path"]) for entry in scan["files"]]

    @staticmethod
    def _sample_is_binary(resolved: Path) -> bool:
        with resolved.open("rb") as fh:
            sample = fh.read(8192)
        return _detect_encoding(sample) == "binary"

    # ------------------------------------------------------------------
    # Log inspection
    # ------------------------------------------------------------------
    def inspect_log(
        self,
        path: str | os.PathLike[str],
        max_error_lines: int = 20,
    ) -> dict[str, Any]:
        """Inspect a log file: level counts, error lines, time range.

        Levels DEBUG/INFO/WARN/ERROR/FATAL are matched on word
        boundaries (``WARNING`` counts as ``WARN``, ``CRITICAL`` as
        ``FATAL``). Error lines carry 1-based line numbers and are
        capped at *max_error_lines*; the true total is always in
        ``error_line_count``. The time range spans the earliest and
        latest valid ISO-like timestamps (``YYYY-MM-DD[ T]HH:MM:SS``
        or date-only). ``is_log`` is a heuristic flag for whether the
        file looks like a log at all.
        """
        if max_error_lines < 0:
            raise InvalidArgumentError("max_error_lines must be >= 0")
        resolved, lines = self._read_lines(path)
        result = parse_log_lines(lines, max_error_lines=max_error_lines)
        result["path"] = self._relative(resolved)
        result["size_bytes"] = resolved.stat().st_size
        return result

    # ------------------------------------------------------------------
    # Markdown inspection
    # ------------------------------------------------------------------
    def inspect_markdown(
        self, path: str | os.PathLike[str]
    ) -> dict[str, Any]:
        """Inspect a Markdown file: outline, links, images, fences.

        Headings (ATX and Setext) are reported with level, text, and
        1-based line number, plus per-level counts. Links and images
        are extracted with their URLs and line numbers, including an
        external (http/https) count. Fenced code blocks contribute a
        language counter. Word, character, and line counts cover the
        whole document.
        """
        resolved, text, _encoding = self._read_text(path)
        result = parse_markdown(text)
        result["path"] = self._relative(resolved)
        result["size_bytes"] = resolved.stat().st_size
        return result

    # ------------------------------------------------------------------
    # JSONL inspection
    # ------------------------------------------------------------------
    def inspect_jsonl(
        self,
        path: str | os.PathLike[str],
        max_bad_lines: int = 20,
    ) -> dict[str, Any]:
        """Inspect a JSON Lines file without aborting on bad lines.

        Each non-blank line is parsed as JSON. Bad lines are reported
        with their 1-based line number and a short error message
        (capped at *max_bad_lines* entries; ``bad_line_count`` is the
        true total). Dict records contribute to a sorted top-level
        key-frequency table; all records contribute to per-type
        counts.
        """
        if max_bad_lines < 0:
            raise InvalidArgumentError("max_bad_lines must be >= 0")
        resolved, lines = self._read_lines(path)
        result = parse_jsonl_lines(lines, max_bad_lines=max_bad_lines)
        result["path"] = self._relative(resolved)
        result["size_bytes"] = resolved.stat().st_size
        return result

    # ------------------------------------------------------------------
    # Magic-byte type sniffing
    # ------------------------------------------------------------------
    def sniff_file_type(
        self, path: str | os.PathLike[str]
    ) -> dict[str, Any]:
        """Detect a file's real type from its magic bytes.

        Recognises PNG/JPEG/GIF/PDF/ZIP/gzip/SQLite/ELF/BMP/WebP/WAV/
        MP3/TAR (``ustar`` at offset 257) and more, falling back to a
        text heuristic and then ``"unknown"``. The detected type is
        compared against the type claimed by the file extension
        (ZIP-family extensions such as ``docx`` count as ``zip``);
        disagreement sets ``mismatch``. The first 16 bytes are
        returned as ``magic_hex`` for evidence.
        """
        resolved = self._require_file(path)
        with resolved.open("rb") as fh:
            sample = fh.read(1024)
        result = sniff_bytes(sample, resolved.suffix)
        result["path"] = self._relative(resolved)
        result["size_bytes"] = resolved.stat().st_size
        return result

    # ------------------------------------------------------------------
    # Content search
    # ------------------------------------------------------------------
    def search_content(
        self,
        pattern: str,
        path: str | os.PathLike[str] = ".",
        regex: bool = False,
        ignore_case: bool = False,
        context_lines: int = 0,
        max_matches: int = 100,
    ) -> dict[str, Any]:
        """Grep-like search over sandboxed text files.

        *path* may be a single file or a directory scanned
        recursively. Binary files are skipped and counted. Each
        match reports its sandbox-relative path, 1-based line
        number, the line text, and up to *context_lines* lines of
        context on each side (never crossing file boundaries). At
        most *max_matches* matches are returned; ``total_matches``
        counts every match and ``truncated`` flags when the cap cut
        results off. An invalid regex raises
        :class:`InvalidArgumentError`.
        """
        if context_lines < 0:
            raise InvalidArgumentError("context_lines must be >= 0")
        if max_matches < 1:
            raise InvalidArgumentError("max_matches must be >= 1")
        matcher = compile_search_matcher(pattern, regex=regex, ignore_case=ignore_case)
        candidates = self._candidate_files(path)

        matches: list[dict[str, Any]] = []
        total_matches = 0
        files_searched = 0
        files_skipped_binary = 0
        for resolved in candidates:
            if self._sample_is_binary(resolved):
                files_skipped_binary += 1
                continue
            _resolved, lines = self._read_lines(self._relative(resolved))
            files_searched += 1
            rel = self._relative(resolved)
            for found in search_lines(lines, matcher, context_lines):
                total_matches += 1
                if len(matches) < max_matches:
                    matches.append({"path": rel, **found})

        return {
            "pattern": pattern,
            "regex": regex,
            "ignore_case": ignore_case,
            "matches": matches,
            "match_count": len(matches),
            "total_matches": total_matches,
            "truncated": total_matches > len(matches),
            "files_searched": files_searched,
            "files_skipped_binary": files_skipped_binary,
        }

    # ------------------------------------------------------------------
    # Near-duplicate detection
    # ------------------------------------------------------------------
    def find_near_duplicates(
        self,
        path: str | os.PathLike[str] = ".",
        threshold: float = 0.8,
        shingle_size: int = 3,
    ) -> dict[str, Any]:
        """Find text files that are near-duplicates of each other.

        Each text file is reduced to its set of word shingles (see
        :func:`word_shingles`); every pair whose Jaccard similarity
        (see :func:`jaccard_similarity`) reaches *threshold* is
        reported, sorted by descending similarity. Binary files are
        skipped. Documents shorter than *shingle_size* words form a
        single whole-document shingle; empty documents have no
        shingles and can only pair at ``threshold == 0``.
        """
        if not isinstance(threshold, (int, float)) or isinstance(
            threshold, bool
        ):
            raise InvalidArgumentError("threshold must be a number in [0, 1]")
        if threshold < 0 or threshold > 1:
            raise InvalidArgumentError("threshold must be in [0, 1]")
        if shingle_size < 1:
            raise InvalidArgumentError("shingle_size must be >= 1")
        candidates = self._candidate_files(path)

        documents: dict[str, set[tuple[str, ...]]] = {}
        files_skipped_binary = 0
        for resolved in candidates:
            if self._sample_is_binary(resolved):
                files_skipped_binary += 1
                continue
            _resolved, text, _encoding = self._read_text(
                self._relative(resolved)
            )
            documents[self._relative(resolved)] = word_shingles(
                text, shingle_size
            )

        pairs = near_duplicate_pairs(documents, float(threshold))
        return {
            "root": self._relative(self._resolve(path))
            if self._resolve(path).is_dir()
            else ".",
            "threshold": float(threshold),
            "shingle_size": shingle_size,
            "file_count": len(documents),
            "files_skipped_binary": files_skipped_binary,
            "pairs": pairs,
            "pair_count": len(pairs),
        }

    # ------------------------------------------------------------------
    # Snapshots
    # ------------------------------------------------------------------
    def snapshot_directory(
        self, path: str | os.PathLike[str] = "."
    ) -> dict[str, Any]:
        """Snapshot a directory tree: per-file size and SHA-256.

        The result is a plain JSON-serializable dict whose
        ``snapshot_id`` is the SHA-256 of the canonical file map, so
        identical trees always produce identical snapshots. Feed two
        snapshots to :meth:`diff_snapshots` to see what changed.
        """
        scan = self.scan_directory(path)
        files: dict[str, dict[str, Any]] = {}
        for entry in scan["files"]:
            resolved = self._require_file(entry["path"])
            files[entry["path"]] = {
                "size_bytes": entry["size_bytes"],
                "sha256": self._sha256(resolved),
            }
        return {
            "root": scan["root"],
            "file_count": len(files),
            "total_size_bytes": sum(
                entry["size_bytes"] for entry in files.values()
            ),
            "files": files,
            "snapshot_id": canonical_snapshot_id(files),
        }

    def diff_snapshots(
        self, old: dict[str, Any], new: dict[str, Any]
    ) -> dict[str, Any]:
        """Diff two snapshots (plain dicts of the snapshot shape).

        Reports added, removed, and changed paths, pairs removed
        with added paths of identical SHA-256 as deterministic moves,
        and counts unchanged files. Neither argument needs to come
        from this analyst instance; any dict with a ``files`` mapping
        of ``{size_bytes, sha256}`` entries works.
        """
        return diff_snapshot_dicts(old, new)

    # ------------------------------------------------------------------
    # CSV schema comparison
    # ------------------------------------------------------------------
    def compare_csv_schema(
        self,
        path_a: str | os.PathLike[str],
        path_b: str | os.PathLike[str],
    ) -> dict[str, Any]:
        """Compare the schemas of two CSV files for drift.

        Reuses :meth:`inspect_csv` on both files, then reports added,
        removed, and common columns, common columns whose inferred
        type changed (``retyped_columns``), both row counts, and
        whether the schemas are identical.
        """
        info_a = self.inspect_csv(path_a)
        info_b = self.inspect_csv(path_b)
        return compare_schema_dicts(info_a, info_b)

    # ------------------------------------------------------------------
    # Audit reports
    # ------------------------------------------------------------------
    def audit_report(
        self,
        path: str | os.PathLike[str] = ".",
        largest_n: int = 10,
    ) -> dict[str, Any]:
        """Audit a directory tree and return the report as a dict.

        Combines a scan, per-file magic-byte sniffing, and exact
        duplicate detection: file counts by extension and by detected
        type, total size, the *largest_n* largest files, empty-file
        count and list, the duplicate summary, and every extension
        mismatch. The report is data only; nothing is written.
        """
        if largest_n < 0:
            raise InvalidArgumentError("largest_n must be >= 0")
        scan = self.scan_directory(path)
        by_extension: Counter[str] = Counter()
        by_type: Counter[str] = Counter()
        mismatches: list[dict[str, Any]] = []
        empty_files: list[str] = []
        text_file_count = 0
        binary_file_count = 0

        for entry in scan["files"]:
            by_extension[entry["extension"]] += 1
            if entry["size_bytes"] == 0:
                empty_files.append(entry["path"])
            sniffed = self.sniff_file_type(entry["path"])
            by_type[str(sniffed["detected_type"])] += 1
            if sniffed["detected_type"] == "text":
                text_file_count += 1
            elif sniffed["detected_type"] != "empty":
                binary_file_count += 1
            if sniffed["mismatch"]:
                mismatches.append(
                    {
                        "path": entry["path"],
                        "detected_type": sniffed["detected_type"],
                        "expected_from_extension": sniffed[
                            "expected_from_extension"
                        ],
                        "extension": entry["extension"],
                    }
                )

        largest = sorted(
            scan["files"], key=lambda e: (-e["size_bytes"], e["path"])
        )[:largest_n]
        duplicates = self.find_duplicates(path)

        return {
            "root": scan["root"],
            "file_count": scan["file_count"],
            "total_size_bytes": scan["total_size_bytes"],
            "by_extension": dict(
                sorted(by_extension.items(), key=lambda kv: (-kv[1], kv[0]))
            ),
            "by_type": dict(
                sorted(by_type.items(), key=lambda kv: (-kv[1], kv[0]))
            ),
            "largest_files": [
                {
                    "path": entry["path"],
                    "size_bytes": entry["size_bytes"],
                    "extension": entry["extension"],
                }
                for entry in largest
            ],
            "empty_file_count": len(empty_files),
            "empty_files": sorted(empty_files),
            "text_file_count": text_file_count,
            "binary_file_count": binary_file_count,
            "duplicates": {
                "group_count": duplicates["group_count"],
                "duplicate_file_count": duplicates["duplicate_file_count"],
                "total_reclaimable_bytes": duplicates[
                    "total_reclaimable_bytes"
                ],
                "duplicate_groups": duplicates["duplicate_groups"],
            },
            "sniff_mismatches": mismatches,
            "sniff_mismatch_count": len(mismatches),
        }

    def audit_report_markdown(
        self,
        path: str | os.PathLike[str] = ".",
        largest_n: int = 10,
    ) -> str:
        """Render :meth:`audit_report` as a Markdown string.

        The Markdown is returned, never written to disk, preserving
        the read-only guarantee.
        """
        return render_audit_markdown(self.audit_report(path, largest_n))

    def audit_report_json(
        self,
        path: str | os.PathLike[str] = ".",
        largest_n: int = 10,
    ) -> str:
        """Render :meth:`audit_report` as a JSON string (returned only)."""
        return render_audit_json(self.audit_report(path, largest_n))


def _json_type_name(value: Any) -> str:
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return "string"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if value is None:
        return "null"
    return type(value).__name__


def _column_stats(values: list[str], null_count: int) -> dict[str, Any]:
    """Infer a column type and compute numeric stats when applicable."""
    if not values:
        return {
            "type": "empty",
            "null_count": null_count,
            "non_null_count": 0,
            "unique_count": 0,
        }

    lowered = {v.lower() for v in values}
    if lowered <= {"true", "false"}:
        return {
            "type": "boolean",
            "null_count": null_count,
            "non_null_count": len(values),
            "unique_count": len(set(values)),
        }

    numbers: list[float] = []
    all_int = True
    all_numeric = True
    for value in values:
        try:
            int(value)
        except ValueError:
            all_int = False
            try:
                numbers.append(float(value))
            except ValueError:
                all_numeric = False
                break
        else:
            numbers.append(float(value))

    if all_numeric:
        stats: dict[str, Any] = {
            "type": "integer" if all_int else "float",
            "null_count": null_count,
            "non_null_count": len(values),
            "unique_count": len(set(values)),
            "min": min(numbers),
            "max": max(numbers),
            "mean": sum(numbers) / len(numbers),
        }
        if all_int:
            stats["min"] = int(stats["min"])
            stats["max"] = int(stats["max"])
        return stats

    return {
        "type": "string",
        "null_count": null_count,
        "non_null_count": len(values),
        "unique_count": len(set(values)),
    }
