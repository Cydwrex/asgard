"""MIME type detection from file content, with an extension-based fallback.

Content sniffing uses ``puremagic`` (pure Python, works the same on Windows and
Linux). If the content is not recognised, :mod:`mimetypes` guesses from the
file name, and the result says which method produced it.
"""

from __future__ import annotations

import mimetypes
from dataclasses import dataclass

import puremagic

SNIFF_BYTES = 8192


@dataclass(frozen=True, slots=True)
class MimeResult:
    """Detected type and how it was found: ``content``, ``extension`` or ``unknown``."""

    mime_type: str | None
    source: str


def _looks_like_text(head: bytes) -> bool:
    if not head or b"\x00" in head:
        return False
    try:
        head.decode("utf-8")
    except UnicodeDecodeError as exc:
        # A multi-byte character cut at the end of the sample is still text.
        return exc.start >= len(head) - 3
    return True


def sniff(head: bytes, name: str = "") -> MimeResult:
    """Detect the MIME type of content whose first bytes are ``head``."""
    sample = head[:SNIFF_BYTES]
    if not sample:
        return MimeResult("application/x-empty", "content")
    try:
        found = puremagic.from_string(sample, mime=True, filename=name or None)
    except (puremagic.PureError, ValueError):
        found = ""
    if found:
        return MimeResult(found, "content")
    guessed, _encoding = mimetypes.guess_type(name) if name else (None, None)
    if guessed:
        return MimeResult(guessed, "extension")
    if _looks_like_text(sample):
        return MimeResult("text/plain", "content")
    return MimeResult(None, "unknown")


def detect_mime(head: bytes, name: str = "") -> str | None:
    """Walker hook: MIME type string or ``None``."""
    return sniff(head, name).mime_type
