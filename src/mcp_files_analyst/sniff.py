"""Magic-byte file-type detection (pure functions, no I/O).

This module inspects the leading bytes of a file and classifies them
against a table of well-known binary signatures (PNG, JPEG, PDF, ZIP,
SQLite, ELF, and so on). It also maps file extensions to the type a
file *claims* to be, so callers can flag extension mismatches such as
PNG bytes hiding inside a ``.txt`` file.

Everything here is a pure function of ``bytes`` / ``str`` inputs: no
file access, no global mutation, no third-party dependencies. The
sandboxed :class:`~mcp_files_analyst.analyst.FileAnalyst` reads the
bytes and delegates the classification to :func:`sniff_bytes`.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MagicSignature:
    """One magic-byte signature checked at a fixed offset."""

    type_name: str
    description: str
    offset: int
    magic: bytes


# Ordered from most specific to least specific. Two-byte signatures
# such as BMP ("BM") are checked last and additionally validated, so
# ordinary text that happens to start with those letters is not
# misclassified.
MAGIC_SIGNATURES: tuple[MagicSignature, ...] = (
    MagicSignature("png", "PNG image", 0, b"\x89PNG\r\n\x1a\n"),
    MagicSignature("jpeg", "JPEG image", 0, b"\xff\xd8\xff"),
    MagicSignature("gif", "GIF image (87a)", 0, b"GIF87a"),
    MagicSignature("gif", "GIF image (89a)", 0, b"GIF89a"),
    MagicSignature("pdf", "PDF document", 0, b"%PDF-"),
    MagicSignature("zip", "ZIP archive", 0, b"PK\x03\x04"),
    MagicSignature("zip", "ZIP archive (empty)", 0, b"PK\x05\x06"),
    MagicSignature("zip", "ZIP archive (spanned)", 0, b"PK\x07\x08"),
    MagicSignature("gzip", "gzip compressed data", 0, b"\x1f\x8b"),
    MagicSignature("sqlite", "SQLite 3 database", 0, b"SQLite format 3\x00"),
    MagicSignature("elf", "ELF executable", 0, b"\x7fELF"),
    MagicSignature("tiff", "TIFF image (little-endian)", 0, b"II\x2a\x00"),
    MagicSignature("tiff", "TIFF image (big-endian)", 0, b"MM\x00\x2a"),
    MagicSignature("ico", "Windows icon", 0, b"\x00\x00\x01\x00"),
    MagicSignature("flac", "FLAC audio", 0, b"fLaC"),
    MagicSignature("ogg", "Ogg container", 0, b"OggS"),
    MagicSignature("xz", "XZ compressed data", 0, b"\xfd7zXZ\x00"),
    MagicSignature("bzip2", "bzip2 compressed data", 0, b"BZh"),
    MagicSignature("7z", "7-Zip archive", 0, b"7z\xbc\xaf\x27\x1c"),
    MagicSignature("rar", "RAR archive", 0, b"Rar!\x1a\x07"),
    MagicSignature("wasm", "WebAssembly module", 0, b"\x00asm"),
    MagicSignature("java_class", "Java class file", 0, b"\xca\xfe\xba\xbe"),
    MagicSignature("mach_o", "Mach-O executable (32-bit)", 0, b"\xfe\xed\xfa\xce"),
    MagicSignature("mach_o", "Mach-O executable (64-bit)", 0, b"\xfe\xed\xfa\xcf"),
    MagicSignature("mach_o", "Mach-O executable (reverse 32-bit)", 0, b"\xce\xfa\xed\xfe"),
    MagicSignature("mach_o", "Mach-O executable (reverse 64-bit)", 0, b"\xcf\xfa\xed\xfe"),
    MagicSignature("mp3", "MP3 audio (ID3 tag)", 0, b"ID3"),
)

TYPE_DESCRIPTIONS: dict[str, str] = {
    "png": "PNG image",
    "jpeg": "JPEG image",
    "gif": "GIF image",
    "pdf": "PDF document",
    "zip": "ZIP archive (including OOXML/JAR-family containers)",
    "gzip": "gzip compressed data",
    "sqlite": "SQLite 3 database",
    "elf": "ELF executable",
    "bmp": "BMP image",
    "webp": "WebP image",
    "wav": "WAV audio",
    "mp3": "MP3 audio",
    "tar": "TAR archive",
    "tiff": "TIFF image",
    "ico": "Windows icon",
    "mp4": "MP4 media (ISO-BMFF)",
    "flac": "FLAC audio",
    "ogg": "Ogg container",
    "xz": "XZ compressed data",
    "bzip2": "bzip2 compressed data",
    "7z": "7-Zip archive",
    "rar": "RAR archive",
    "pe": "Windows PE executable",
    "wasm": "WebAssembly module",
    "java_class": "Java class file",
    "mach_o": "Mach-O executable",
    "text": "Plain text",
    "empty": "Empty file",
    "unknown": "Unknown binary data",
}

# Extensions whose payload is a ZIP container. A ``.docx`` file whose
# magic bytes say "zip" is correctly labelled, not a mismatch.
ZIP_FAMILY_EXTENSIONS: frozenset[str] = frozenset(
    {
        "zip",
        "jar",
        "war",
        "ear",
        "docx",
        "xlsx",
        "pptx",
        "epub",
        "odt",
        "ods",
        "odp",
        "apk",
        "cbz",
    }
)

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        "txt",
        "text",
        "md",
        "markdown",
        "rst",
        "csv",
        "tsv",
        "json",
        "jsonl",
        "ndjson",
        "log",
        "py",
        "js",
        "ts",
        "html",
        "htm",
        "xml",
        "yaml",
        "yml",
        "toml",
        "ini",
        "cfg",
        "sh",
        "c",
        "h",
        "cpp",
        "java",
        "rs",
        "go",
        "rb",
        "php",
        "css",
        "sql",
    }
)

EXTENSION_TYPE_MAP: dict[str, str] = {
    "png": "png",
    "jpg": "jpeg",
    "jpeg": "jpeg",
    "jpe": "jpeg",
    "gif": "gif",
    "pdf": "pdf",
    "gz": "gzip",
    "gzip": "gzip",
    "tgz": "gzip",
    "sqlite": "sqlite",
    "sqlite3": "sqlite",
    "db": "sqlite",
    "elf": "elf",
    "bmp": "bmp",
    "dib": "bmp",
    "webp": "webp",
    "wav": "wav",
    "wave": "wav",
    "mp3": "mp3",
    "tar": "tar",
    "tif": "tiff",
    "tiff": "tiff",
    "ico": "ico",
    "mp4": "mp4",
    "m4a": "mp4",
    "m4v": "mp4",
    "mov": "mp4",
    "flac": "flac",
    "ogg": "ogg",
    "oga": "ogg",
    "ogv": "ogg",
    "xz": "xz",
    "bz2": "bzip2",
    "7z": "7z",
    "rar": "rar",
    "exe": "pe",
    "dll": "pe",
    "wasm": "wasm",
    "class": "java_class",
}


def normalize_extension(extension: str) -> str:
    """Return the lower-cased extension without a leading dot."""
    ext = extension.strip().lower()
    if ext.startswith("."):
        ext = ext[1:]
    return ext


def is_zip_family_extension(extension: str) -> bool:
    """True when *extension* names a ZIP-container format."""
    return normalize_extension(extension) in ZIP_FAMILY_EXTENSIONS


def expected_from_extension(extension: str) -> str | None:
    """Map a file extension to the type it claims, or ``None``.

    ZIP-family extensions (``docx``, ``jar``, ``epub``, ...) map to
    ``"zip"``; known text extensions map to ``"text"``; unrecognised
    extensions map to ``None`` (no claim to check against).
    """
    ext = normalize_extension(extension)
    if not ext:
        return None
    if ext in ZIP_FAMILY_EXTENSIONS:
        return "zip"
    if ext in EXTENSION_TYPE_MAP:
        return EXTENSION_TYPE_MAP[ext]
    if ext in TEXT_EXTENSIONS:
        return "text"
    return None


def describe_type(type_name: str) -> str:
    """Human-readable description for a detected type name."""
    return TYPE_DESCRIPTIONS.get(type_name, "Unknown binary data")


def _matches_at(data: bytes, offset: int, magic: bytes) -> bool:
    end = offset + len(magic)
    if len(data) < end:
        return False
    return data[offset:end] == magic


def _detect_riff(data: bytes) -> str | None:
    """Classify RIFF containers (WebP, WAV) by their form type."""
    if not _matches_at(data, 0, b"RIFF") or len(data) < 12:
        return None
    form = data[8:12]
    if form == b"WEBP":
        return "webp"
    if form == b"WAVE":
        return "wav"
    return None


def _detect_mp4(data: bytes) -> str | None:
    """Classify ISO-BMFF files by the ``ftyp`` box at offset 4."""
    if _matches_at(data, 4, b"ftyp"):
        return "mp4"
    return None


def _detect_mp3_frame(data: bytes) -> str | None:
    """Classify MP3 by an MPEG audio frame-sync header."""
    if len(data) < 2 or data[0] != 0xFF:
        return None
    # Second byte: 11 sync bits, then MPEG version/layer bits. The
    # common Layer III headers are 0xFB / 0xF3 / 0xF2 (and 0xFA etc.
    # with the protection bit cleared).
    if data[1] in (0xFB, 0xFA, 0xF3, 0xF2, 0xE3, 0xE2):
        return "mp3"
    return None


def _detect_tar(data: bytes) -> str | None:
    """Classify TAR archives by the ``ustar`` marker at offset 257."""
    if len(data) < 263:
        return None
    marker = data[257:262]
    if marker == b"ustar":
        return "tar"
    return None


def _detect_bmp(data: bytes) -> str | None:
    """Classify BMP, requiring the reserved header bytes to be zero."""
    if not _matches_at(data, 0, b"BM"):
        return None
    if len(data) >= 10 and data[6:10] != b"\x00\x00\x00\x00":
        return None
    if len(data) < 26:
        return None
    return "bmp"


def _detect_pe(data: bytes) -> str | None:
    """Classify DOS/PE executables by the ``MZ`` header."""
    if _matches_at(data, 0, b"MZ"):
        return "pe"
    return None


def detect_magic(data: bytes) -> str | None:
    """Return the type name for *data*'s magic bytes, or ``None``.

    ``None`` means no known signature matched; the caller decides
    whether the payload looks like text or unknown binary data.
    """
    if not data:
        return None
    for signature in MAGIC_SIGNATURES:
        if _matches_at(data, signature.offset, signature.magic):
            return signature.type_name
    for detector in (
        _detect_riff,
        _detect_mp4,
        _detect_mp3_frame,
        _detect_tar,
        _detect_bmp,
        _detect_pe,
    ):
        detected = detector(data)
        if detected is not None:
            return detected
    return None


def looks_like_text(data: bytes) -> bool:
    """Heuristic: no NUL bytes and mostly printable / decodable."""
    if not data:
        return True
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        pass
    # Fall back to a printable-ratio check so legacy 8-bit text
    # (latin-1 / GB18030 payloads) still counts as text.
    printable = sum(
        1
        for byte in data
        if byte in (0x09, 0x0A, 0x0D) or 0x20 <= byte <= 0x7E or byte >= 0x80
    )
    return printable / len(data) >= 0.95


def magic_hex_prefix(data: bytes, length: int = 16) -> str:
    """Lower-case hex of the first *length* bytes of *data*."""
    if length < 0:
        raise ValueError("length must be >= 0")
    return data[:length].hex()


def sniff_bytes(data: bytes, extension: str = "") -> dict[str, object]:
    """Classify *data* and compare it against *extension*'s claim.

    Returns a JSON-serializable dict with the detected type, the type
    expected from the extension, a mismatch flag, and the magic hex
    prefix. An empty payload is reported as ``"empty"`` and never
    counts as a mismatch (there is no evidence either way).
    """
    ext = normalize_extension(extension)
    expected = expected_from_extension(ext)
    if not data:
        detected = "empty"
        mismatch = False
    else:
        detected = detect_magic(data)
        if detected is None:
            detected = "text" if looks_like_text(data) else "unknown"
        if expected is None:
            mismatch = False
        else:
            mismatch = detected != expected
    return {
        "detected_type": detected,
        "description": describe_type(detected),
        "expected_from_extension": expected,
        "extension": ext,
        "mismatch": mismatch,
        "extension_mismatch": mismatch,
        "is_text": detected == "text",
        "magic_hex": magic_hex_prefix(data),
        "sampled_bytes": len(data),
    }
