"""Bounded UTF-8 ingestion and source-aligned chunking."""

import base64
import binascii
import hashlib
from pathlib import PurePosixPath

MAX_SOURCE_BYTES = 1024 * 1024
MAX_INGEST_BODY = 4 * ((MAX_SOURCE_BYTES + 2) // 3) + 4096
CHUNK_SIZE = 800
CHUNK_OVERLAP = 120
CHUNK_VERSION = "character-v1"
FORMATS = {".txt": "text/plain", ".md": "text/markdown", ".markdown": "text/markdown"}


def prepare_source(filename, encoded):
    if (not isinstance(filename, str) or not 1 <= len(filename) <= 200
            or filename != filename.strip() or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in filename)
            or any(c in filename for c in "/\\:")):
        raise ValueError("Invalid filename")
    media_type = FORMATS.get(PurePosixPath(filename).suffix.lower())
    if media_type is None:
        raise ValueError("Unsupported format: use .txt, .md or .markdown")
    if not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_SOURCE_BYTES + 2) // 3):
        raise ValueError("Invalid or oversized base64 content")
    try:
        raw = base64.b64decode(encoded, validate=True)
        text = raw.decode("utf-8-sig")
    except (ValueError, binascii.Error) as error:
        raise ValueError("Content must be valid base64-encoded UTF-8") from error
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError("Source exceeds 1 MiB")
    if not text.strip() or "\x00" in text:
        raise ValueError("Source must contain non-empty text without NUL characters")
    return {"filename": filename, "media_type": media_type, "raw": raw,
            "text": text, "sha256": hashlib.sha256(raw).hexdigest()}


def chunk_text(text):
    """Return overlapping source slices with half-open Unicode character offsets."""
    chunks = []
    start = 0
    while start < len(text):
        end = min(start + CHUNK_SIZE, len(text))
        if end < len(text):
            # Prefer a nearby whitespace boundary while guaranteeing progress.
            minimum = start + CHUNK_SIZE // 2
            for boundary in range(end, minimum, -1):
                if text[boundary - 1].isspace():
                    end = boundary
                    break
        chunks.append({"ordinal": len(chunks), "start_offset": start,
                       "end_offset": end, "text": text[start:end]})
        if end == len(text):
            break
        start = end - CHUNK_OVERLAP
    return chunks
