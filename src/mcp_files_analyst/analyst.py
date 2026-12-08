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
