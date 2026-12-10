"""Pure text-processing helpers: shingles, logs, Markdown, JSONL,
content search, snapshot diffing, CSV schema comparison, and audit
report rendering.

Every function here is a pure function of its arguments (strings,
lists of lines, or plain dicts). File access and sandbox enforcement
live in :mod:`mcp_files_analyst.analyst`; this module only computes.
That separation is what lets the test-suite check these helpers
against independent brute-force reference implementations.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Callable

from .errors import InvalidArgumentError

_WORD_RE = re.compile(r"[A-Za-z0-9_]+")

# ----------------------------------------------------------------------
# Word shingles and Jaccard similarity
# ----------------------------------------------------------------------


def tokenize_words(text: str) -> list[str]:
    """Lower-cased ``[A-Za-z0-9_]+`` tokens of *text*, in order."""
    return [match.group(0).lower() for match in _WORD_RE.finditer(text)]


def word_shingles(text: str, k: int = 3) -> set[tuple[str, ...]]:
    """Return the set of word *k*-shingles of *text*.

    Tokens are lower-cased ``[A-Za-z0-9_]+`` words. A document with
    at least *k* tokens yields every length-*k* consecutive token
    window. A non-empty document shorter than *k* yields a single
    shingle holding all of its tokens, so two identical short
    documents still compare as identical instead of both collapsing
    to the empty set. An empty document (no tokens) yields the
    empty set.
    """
    if k < 1:
        raise ValueError("shingle size k must be >= 1")
    tokens = tokenize_words(text)
    if not tokens:
        return set()
    if len(tokens) < k:
        return {tuple(tokens)}
    return {
        tuple(tokens[i : i + k]) for i in range(len(tokens) - k + 1)
    }


def jaccard_similarity(
    a: set[tuple[str, ...]], b: set[tuple[str, ...]]
) -> float:
    """Jaccard similarity ``|A ∩ B| / |A ∪ B|`` of two shingle sets.

    Two empty sets are defined as identical (similarity ``1.0``);
    exactly one empty set gives ``0.0``.
    """
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    intersection = len(a & b)
    union = len(a | b)
    return intersection / union


def near_duplicate_pairs(
    documents: dict[str, set[tuple[str, ...]]],
    threshold: float,
) -> list[dict[str, Any]]:
    """All document pairs whose Jaccard similarity is >= *threshold*.

    Candidate pairs are generated from a shingle inverted index (a
    pair with similarity > 0 must share at least one shingle), then
    verified with the exact Jaccard computation, so the result is
    identical to a brute-force all-pairs scan for any threshold in
    ``(0, 1]``. For ``threshold == 0`` every pair qualifies by
    definition and all pairs are enumerated directly. A length
    filter (``min(|A|,|B|) / max(|A|,|B|) >= threshold`` is necessary
    for Jaccard >= threshold) prunes candidates before scoring.
    Pairs are returned sorted by descending similarity, then by
    file names, with ``file_a < file_b`` lexicographically.
    """
    names = sorted(documents)
    pairs: list[dict[str, Any]] = []

    def record(name_a: str, name_b: str) -> None:
        set_a = documents[name_a]
        set_b = documents[name_b]
        similarity = jaccard_similarity(set_a, set_b)
        if similarity >= threshold:
            pairs.append(
                {
                    "file_a": name_a,
                    "file_b": name_b,
                    "similarity": similarity,
                    "shared_shingles": len(set_a & set_b),
                    "shingles_a": len(set_a),
                    "shingles_b": len(set_b),
                }
            )

    if threshold <= 0.0:
        for i, name_a in enumerate(names):
            for name_b in names[i + 1 :]:
                record(name_a, name_b)
    else:
        index: dict[tuple[str, ...], list[str]] = defaultdict(list)
        for name in names:
            for shingle in documents[name]:
                index[shingle].append(name)
        candidates: set[tuple[str, str]] = set()
        for holders in index.values():
            if len(holders) < 2:
                continue
            holders_sorted = sorted(holders)
            for i, name_a in enumerate(holders_sorted):
                for name_b in holders_sorted[i + 1 :]:
                    candidates.add((name_a, name_b))
        for name_a, name_b in sorted(candidates):
            size_a = len(documents[name_a])
            size_b = len(documents[name_b])
            if size_a == 0 or size_b == 0:
                continue
            if min(size_a, size_b) / max(size_a, size_b) < threshold:
                continue
            record(name_a, name_b)

    pairs.sort(
        key=lambda pair: (-pair["similarity"], pair["file_a"], pair["file_b"])
    )
    return pairs


# ----------------------------------------------------------------------
# Log parsing
# ----------------------------------------------------------------------

LEVEL_ALIASES: dict[str, str] = {
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERROR": "ERROR",
    "FATAL": "FATAL",
    "CRITICAL": "FATAL",
}

CANONICAL_LEVELS: tuple[str, ...] = ("DEBUG", "INFO", "WARN", "ERROR", "FATAL")

_LEVEL_RE = re.compile(
    r"\b(DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\b", re.IGNORECASE
)
_DATETIME_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
_DATE_ONLY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _parse_timestamp(raw: str) -> datetime | None:
    """Parse an ISO-like timestamp, returning ``None`` if invalid."""
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if parsed.tzinfo is not None:
            parsed = parsed.replace(tzinfo=None)
        return parsed
    return None


def extract_timestamps(line: str) -> list[tuple[str, datetime]]:
    """All valid ISO-like timestamps in *line* as ``(raw, parsed)``.

    Full datetimes are matched first; date-only matches that fall
    inside a datetime match are not double-counted.
    """
    found: list[tuple[str, datetime]] = []
    covered: list[tuple[int, int]] = []
    for match in _DATETIME_RE.finditer(line):
        parsed = _parse_timestamp(match.group(0))
        if parsed is not None:
            found.append((match.group(0), parsed))
            covered.append(match.span())
    for match in _DATE_ONLY_RE.finditer(line):
        start, end = match.span()
        if any(start >= c_start and end <= c_end for c_start, c_end in covered):
            continue
        parsed = _parse_timestamp(match.group(0))
        if parsed is not None:
            found.append((match.group(0), parsed))
    return found


def parse_log_lines(
    lines: list[str], max_error_lines: int = 20
) -> dict[str, Any]:
    """Analyse log *lines*: level counts, errors, and time range.

    Level tokens are matched case-insensitively on word boundaries;
    ``WARNING`` counts as ``WARN`` and ``CRITICAL`` as ``FATAL``.
    Error lines (``ERROR`` / ``FATAL``) keep their 1-based line
    numbers and are capped at *max_error_lines* entries, while
    ``error_line_count`` always reports the true total. The time
    range is the earliest/latest valid ISO-like timestamp seen.
    ``is_log`` is a heuristic: at least one level token, plus either
    a timestamp, at least three level lines, or a level-line ratio
    of at least 10%.
    """
    if max_error_lines < 0:
        raise InvalidArgumentError("max_error_lines must be >= 0")
    level_counts: dict[str, int] = {level: 0 for level in CANONICAL_LEVELS}
    error_lines: list[dict[str, Any]] = []
    error_line_count = 0
    level_line_count = 0
    timestamps: list[tuple[str, datetime]] = []

    for index, line in enumerate(lines, start=1):
        timestamps.extend(extract_timestamps(line))
        match = _LEVEL_RE.search(line)
        if match is None:
            continue
        level = LEVEL_ALIASES[match.group(1).upper()]
        level_counts[level] += 1
        level_line_count += 1
        if level in ("ERROR", "FATAL"):
            error_line_count += 1
            if len(error_lines) < max_error_lines:
                error_lines.append(
                    {
                        "line_number": index,
                        "level": level,
                        "line": line,
                    }
                )

    line_count = len(lines)
    if timestamps:
        first_raw, _ = min(timestamps, key=lambda item: item[1])
        last_raw, _ = max(timestamps, key=lambda item: item[1])
        time_range: dict[str, Any] = {
            "first": first_raw,
            "last": last_raw,
            "timestamp_count": len(timestamps),
        }
    else:
        time_range = {"first": None, "last": None, "timestamp_count": 0}

    level_ratio = (level_line_count / line_count) if line_count else 0.0
    is_log = level_line_count > 0 and (
        len(timestamps) > 0 or level_line_count >= 3 or level_ratio >= 0.1
    )

    return {
        "line_count": line_count,
        "level_counts": level_counts,
        "level_line_count": level_line_count,
        "error_line_count": error_line_count,
        "error_lines": error_lines,
        "error_lines_truncated": error_line_count > len(error_lines),
        "time_range": time_range,
        "is_log": is_log,
    }


# ----------------------------------------------------------------------
# Markdown parsing
# ----------------------------------------------------------------------

_ATX_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_SETEXT_RE = re.compile(r"^(=+|-+)\s*$")
_FENCE_RE = re.compile(r"^\s*(```+|~~~+)\s*([^\s`~]*)\s*$")
_LINK_RE = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")


def _is_external_url(url: str) -> bool:
    lowered = url.lower()
    return lowered.startswith("http://") or lowered.startswith("https://")


def parse_markdown(text: str) -> dict[str, Any]:
    """Extract a Markdown outline, links, images, and code fences.

    ATX (``#``) and Setext (``===`` / ``---`` underline) headings are
    recognised outside fenced code blocks. Links (``[text](url)``)
    and images (``![alt](url)``) are collected with 1-based line
    numbers, again skipping fenced code. Fenced blocks delimited by
    triple backticks or tildes contribute their info-string language
    (``"(none)"`` when absent) to ``code_languages``.
    """
    lines = text.splitlines()
    headings: list[dict[str, Any]] = []
    links: list[dict[str, Any]] = []
    images: list[dict[str, Any]] = []
    code_languages: Counter[str] = Counter()
    code_block_count = 0
    in_fence = False
    fence_marker = ""
    previous_line = ""

    for index, line in enumerate(lines, start=1):
        fence_match = _FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_marker = marker[:3]
                code_block_count += 1
                language = fence_match.group(2).strip().lower()
                code_languages[language if language else "(none)"] += 1
            elif marker[:3] == fence_marker:
                in_fence = False
                fence_marker = ""
            previous_line = line
            continue
        if in_fence:
            previous_line = line
            continue

        heading_match = _ATX_HEADING_RE.match(line)
        if heading_match:
            headings.append(
                {
                    "level": len(heading_match.group(1)),
                    "text": heading_match.group(2).strip(),
                    "line_number": index,
                }
            )
        else:
            setext_match = _SETEXT_RE.match(line)
            if (
                setext_match
                and previous_line.strip()
                and not previous_line.lstrip().startswith(("#", "-", "*", ">"))
                and not _SETEXT_RE.match(previous_line)
            ):
                level = 1 if setext_match.group(1).startswith("=") else 2
                headings.append(
                    {
                        "level": level,
                        "text": previous_line.strip(),
                        "line_number": index - 1,
                    }
                )

        for link_match in _LINK_RE.finditer(line):
            is_image = link_match.group(1) == "!"
            label = link_match.group(2)
            url = link_match.group(3)
            if is_image:
                images.append(
                    {"alt": label, "url": url, "line_number": index}
                )
            else:
                links.append(
                    {"text": label, "url": url, "line_number": index}
                )
        previous_line = line

    heading_counts: dict[str, int] = {str(level): 0 for level in range(1, 7)}
    for heading in headings:
        heading_counts[str(heading["level"])] += 1

    return {
        "headings": headings,
        "heading_count": len(headings),
        "heading_counts": heading_counts,
        "links": links,
        "link_count": len(links),
        "external_link_count": sum(
            1 for link in links if _is_external_url(link["url"])
        ),
        "images": images,
        "image_count": len(images),
        "external_image_count": sum(
            1 for image in images if _is_external_url(image["url"])
        ),
        "code_block_count": code_block_count,
        "code_languages": dict(
            sorted(code_languages.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
        "word_count": len(tokenize_words(text)),
        "char_count": len(text),
        "line_count": len(lines),
    }


# ----------------------------------------------------------------------
# JSONL parsing
# ----------------------------------------------------------------------


def json_type_name(value: Any) -> str:
    """JSON type name of a parsed value."""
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


def parse_jsonl_lines(
    lines: list[str], max_bad_lines: int = 20
) -> dict[str, Any]:
    """Parse JSONL *lines*, reporting bad lines without aborting.

    Blank lines are counted separately. Successfully parsed records
    contribute to ``record_count`` and ``record_type_counts``; dict
    records contribute their top-level keys to ``key_frequency``
    (sorted by descending count, then key). Bad lines keep a short
    error message and are capped at *max_bad_lines* entries while
    ``bad_line_count`` reports the true total.
    """
    if max_bad_lines < 0:
        raise InvalidArgumentError("max_bad_lines must be >= 0")
    record_count = 0
    blank_line_count = 0
    bad_line_count = 0
    bad_lines: list[dict[str, Any]] = []
    key_counter: Counter[str] = Counter()
    type_counter: Counter[str] = Counter()
    dict_record_count = 0

    for index, line in enumerate(lines, start=1):
        if not line.strip():
            blank_line_count += 1
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            bad_line_count += 1
            if len(bad_lines) < max_bad_lines:
                bad_lines.append(
                    {
                        "line_number": index,
                        "error": str(exc)[:120],
                        "line": line[:120],
                    }
                )
            continue
        record_count += 1
        type_counter[json_type_name(record)] += 1
        if isinstance(record, dict):
            dict_record_count += 1
            for key in record.keys():
                key_counter[str(key)] += 1

    key_frequency = dict(
        sorted(key_counter.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    return {
        "line_count": len(lines),
        "record_count": record_count,
        "dict_record_count": dict_record_count,
        "blank_line_count": blank_line_count,
        "bad_line_count": bad_line_count,
        "bad_lines": bad_lines,
        "bad_lines_truncated": bad_line_count > len(bad_lines),
        "key_frequency": key_frequency,
        "distinct_key_count": len(key_counter),
        "record_type_counts": dict(sorted(type_counter.items())),
    }


# ----------------------------------------------------------------------
# Content search
# ----------------------------------------------------------------------


def compile_search_matcher(
    pattern: str, regex: bool = False, ignore_case: bool = False
) -> Callable[[str], bool]:
    """Build a line matcher for *pattern*.

    Literal mode is a substring test; regex mode compiles *pattern*
    and raises :class:`InvalidArgumentError` for an invalid
    expression. ``ignore_case`` applies to both modes.
    """
    if not isinstance(pattern, str) or pattern == "":
        raise InvalidArgumentError("pattern must be a non-empty string")
    if regex:
        flags = re.IGNORECASE if ignore_case else 0
        try:
            compiled = re.compile(pattern, flags)
        except re.error as exc:
            raise InvalidArgumentError(
                f"Invalid regular expression {pattern!r}: {exc}"
            ) from exc
        return lambda line: compiled.search(line) is not None
    if ignore_case:
        needle = pattern.casefold()
        return lambda line: needle in line.casefold()
    return lambda line: pattern in line


def search_lines(
    lines: list[str],
    matcher: Callable[[str], bool],
    context_lines: int = 0,
) -> list[dict[str, Any]]:
    """All matches of *matcher* in *lines* with surrounding context."""
    if context_lines < 0:
        raise InvalidArgumentError("context_lines must be >= 0")
    matches: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        if not matcher(line):
            continue
        before_start = max(0, index - context_lines)
        after_end = min(len(lines), index + 1 + context_lines)
        matches.append(
            {
                "line_number": index + 1,
                "line": line,
                "context_before": lines[before_start:index],
                "context_after": lines[index + 1 : after_end],
            }
        )
    return matches


# ----------------------------------------------------------------------
# Snapshot diffing
# ----------------------------------------------------------------------


def canonical_snapshot_id(files: dict[str, dict[str, Any]]) -> str:
    """Deterministic snapshot id: SHA-256 of the canonical file map."""
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_snapshot(snapshot: Any, label: str) -> dict[str, dict[str, Any]]:
    if not isinstance(snapshot, dict):
        raise InvalidArgumentError(f"{label} snapshot must be a dict")
    files = snapshot.get("files")
    if not isinstance(files, dict):
        raise InvalidArgumentError(
            f"{label} snapshot must contain a 'files' dict"
        )
    for rel, entry in files.items():
        if not isinstance(entry, dict) or "sha256" not in entry:
            raise InvalidArgumentError(
                f"{label} snapshot entry {rel!r} must contain 'sha256'"
            )
    return files


def diff_snapshot_dicts(
    old: dict[str, Any], new: dict[str, Any]
) -> dict[str, Any]:
    """Diff two snapshot dicts of the ``snapshot_directory`` shape.

    Paths present in both with equal SHA-256 are unchanged; paths in
    both with different hashes are changed. Removed and added paths
    sharing an identical SHA-256 are paired as moves: within each
    hash group, removed paths and added paths are sorted and zipped
    in order, so pairing is fully deterministic. Unpaired paths stay
    in ``added`` / ``removed``.
    """
    old_files = _validate_snapshot(old, "old")
    new_files = _validate_snapshot(new, "new")

    old_paths = set(old_files)
    new_paths = set(new_files)
    common = old_paths & new_paths

    changed: list[dict[str, Any]] = []
    unchanged_count = 0
    for rel in sorted(common):
        old_sha = old_files[rel]["sha256"]
        new_sha = new_files[rel]["sha256"]
        if old_sha == new_sha:
            unchanged_count += 1
        else:
            changed.append(
                {
                    "path": rel,
                    "old_sha256": old_sha,
                    "new_sha256": new_sha,
                    "old_size_bytes": old_files[rel].get("size_bytes"),
                    "new_size_bytes": new_files[rel].get("size_bytes"),
                }
            )

    removed_by_sha: dict[str, list[str]] = defaultdict(list)
    for rel in sorted(old_paths - new_paths):
        removed_by_sha[old_files[rel]["sha256"]].append(rel)
    added_by_sha: dict[str, list[str]] = defaultdict(list)
    for rel in sorted(new_paths - old_paths):
        added_by_sha[new_files[rel]["sha256"]].append(rel)

    moved: list[dict[str, Any]] = []
    added: list[str] = []
    removed: list[str] = []
    for sha in sorted(set(removed_by_sha) | set(added_by_sha)):
        removed_group = sorted(removed_by_sha.get(sha, []))
        added_group = sorted(added_by_sha.get(sha, []))
        pair_count = min(len(removed_group), len(added_group))
        for i in range(pair_count):
            moved.append(
                {
                    "from_path": removed_group[i],
                    "to_path": added_group[i],
                    "sha256": sha,
                }
            )
        removed.extend(removed_group[pair_count:])
        added.extend(added_group[pair_count:])

    moved.sort(key=lambda item: (item["from_path"], item["to_path"]))
    return {
        "added": sorted(added),
        "removed": sorted(removed),
        "changed": changed,
        "moved": moved,
        "unchanged_count": unchanged_count,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "moved_count": len(moved),
    }


# ----------------------------------------------------------------------
# CSV schema comparison
# ----------------------------------------------------------------------


def compare_schema_dicts(
    info_a: dict[str, Any], info_b: dict[str, Any]
) -> dict[str, Any]:
    """Compare two ``inspect_csv`` results as schemas.

    ``added_columns`` are columns in B but not A (B's order),
    ``removed_columns`` columns in A but not B (A's order), and
    ``common_columns`` the intersection in A's order. A common column
    whose inferred type differs is reported under
    ``retyped_columns``. ``identical_schema`` is true when the column
    sets and inferred types match (column order is reported
    separately as ``column_order_same``).
    """
    columns_a: list[str] = list(info_a.get("columns", []))
    columns_b: list[str] = list(info_b.get("columns", []))
    set_a = set(columns_a)
    set_b = set(columns_b)
    stats_a: dict[str, Any] = info_a.get("column_stats", {})
    stats_b: dict[str, Any] = info_b.get("column_stats", {})

    added = [col for col in columns_b if col not in set_a]
    removed = [col for col in columns_a if col not in set_b]
    common = [col for col in columns_a if col in set_b]

    retyped: list[dict[str, Any]] = []
    for col in common:
        type_a = stats_a.get(col, {}).get("type", "empty")
        type_b = stats_b.get(col, {}).get("type", "empty")
        if type_a != type_b:
            retyped.append(
                {"column": col, "type_a": type_a, "type_b": type_b}
            )

    return {
        "path_a": info_a.get("path"),
        "path_b": info_b.get("path"),
        "columns_a": columns_a,
        "columns_b": columns_b,
        "added_columns": added,
        "removed_columns": removed,
        "common_columns": common,
        "retyped_columns": retyped,
        "row_count_a": info_a.get("row_count", 0),
        "row_count_b": info_b.get("row_count", 0),
        "column_order_same": columns_a == columns_b,
        "identical_schema": not added and not removed and not retyped,
    }


# ----------------------------------------------------------------------
# Audit report rendering
# ----------------------------------------------------------------------


def render_audit_json(audit: dict[str, Any]) -> str:
    """Render an audit dict as stable, sorted JSON text."""
    return json.dumps(audit, indent=2, sort_keys=True, ensure_ascii=False)


def render_audit_markdown(audit: dict[str, Any]) -> str:
    """Render an audit dict as a deterministic Markdown report."""
    lines: list[str] = []
    lines.append("# File Audit Report")
    lines.append("")
    lines.append(f"- Root: `{audit.get('root', '.')}`")
    lines.append(f"- Files: {audit.get('file_count', 0)}")
    lines.append(f"- Total size: {audit.get('total_size_bytes', 0)} bytes")
    lines.append(f"- Empty files: {audit.get('empty_file_count', 0)}")
    lines.append(f"- Text files: {audit.get('text_file_count', 0)}")
    lines.append(f"- Binary files: {audit.get('binary_file_count', 0)}")
    lines.append("")

    lines.append("## Files by Extension")
    lines.append("")
    by_extension: dict[str, int] = audit.get("by_extension", {})
    if by_extension:
        lines.append("| Extension | Files |")
        lines.append("| --- | ---: |")
        for ext, count in by_extension.items():
            label = ext if ext else "(none)"
            lines.append(f"| {label} | {count} |")
    else:
        lines.append("No files found.")
    lines.append("")

    lines.append("## Files by Detected Type")
    lines.append("")
    by_type: dict[str, int] = audit.get("by_type", {})
    if by_type:
        lines.append("| Detected type | Files |")
        lines.append("| --- | ---: |")
        for type_name, count in by_type.items():
            lines.append(f"| {type_name} | {count} |")
    else:
        lines.append("No files found.")
    lines.append("")

    lines.append("## Largest Files")
    lines.append("")
    largest: list[dict[str, Any]] = audit.get("largest_files", [])
    if largest:
        lines.append("| Path | Size (bytes) |")
        lines.append("| --- | ---: |")
        for entry in largest:
            lines.append(
                f"| {entry.get('path', '')} | {entry.get('size_bytes', 0)} |"
            )
    else:
        lines.append("No files found.")
    lines.append("")

    lines.append("## Exact Duplicates")
    lines.append("")
    duplicates: dict[str, Any] = audit.get("duplicates", {})
    lines.append(f"- Duplicate groups: {duplicates.get('group_count', 0)}")
    lines.append(
        f"- Duplicate files: {duplicates.get('duplicate_file_count', 0)}"
    )
    lines.append(
        f"- Reclaimable bytes: {duplicates.get('total_reclaimable_bytes', 0)}"
    )
    for group in duplicates.get("duplicate_groups", []):
        files = ", ".join(group.get("files", []))
        lines.append(
            f"- {group.get('count', 0)} copies "
            f"({group.get('size_bytes', 0)} bytes each): {files}"
        )
    lines.append("")

    lines.append("## Extension Mismatches")
    lines.append("")
    mismatches: list[dict[str, Any]] = audit.get("sniff_mismatches", [])
    if mismatches:
        lines.append("| Path | Detected | Expected |")
        lines.append("| --- | --- | --- |")
        for entry in mismatches:
            lines.append(
                f"| {entry.get('path', '')} "
                f"| {entry.get('detected_type', '')} "
                f"| {entry.get('expected_from_extension', '')} |"
            )
    else:
        lines.append("No extension mismatches detected.")
    lines.append("")

    lines.append("## Empty Files")
    lines.append("")
    empty_files: list[str] = audit.get("empty_files", [])
    if empty_files:
        for rel in empty_files:
            lines.append(f"- {rel}")
    else:
        lines.append("No empty files.")
    lines.append("")
    return "\n".join(lines)
