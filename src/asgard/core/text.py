"""Text that can always be stored, hashed and shown.

File names do not have to be valid Unicode. On Linux a name is any byte
string, and Python represents bytes that are not UTF-8 as lone surrogates
(``\\udcff`` for byte ``0xff``). On Windows an NTFS name may contain unpaired
UTF-16 surrogates. Such strings cannot be encoded as UTF-8, so SQLite, JSON
hashing and PDF output would fail on them.

:func:`safe_text` replaces every lone surrogate with a visible escape:
``\\xff`` for a byte that was not UTF-8, ``\\udXXX`` for any other surrogate.
Valid text is returned unchanged, so the stored form of ordinary names (and
every hash computed from it) is the same as before.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_SURROGATE = re.compile("[\ud800-\udfff]")
_ESCAPED_BYTE = re.compile(r"\\x([89a-f][0-9a-f])")


def _escape(match: re.Match[str]) -> str:
    code = ord(match.group())
    if 0xDC80 <= code <= 0xDCFF:  # a byte that was not UTF-8 (surrogateescape)
        return f"\\x{code - 0xDC00:02x}"
    return f"\\u{code:04x}"


def safe_text(value: str) -> str:
    """``value`` with lone surrogates replaced by visible escapes."""
    return _SURROGATE.sub(_escape, value)


def has_unsafe_text(value: str) -> bool:
    """True if ``value`` contains a lone surrogate."""
    return _SURROGATE.search(value) is not None


def safe_value(value: Any) -> Any:
    """Apply :func:`safe_text` to every string in nested dicts, lists and tuples."""
    if isinstance(value, str):
        return safe_text(value) if has_unsafe_text(value) else value
    if isinstance(value, Mapping):
        return {safe_value(k): safe_value(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return type(value)(safe_value(v) for v in value)
    return value


def restore_bytes(value: str) -> str:
    """Undo the ``\\xHH`` escapes of :func:`safe_text` (bytes 0x80-0xff).

    Used only as a second try when a stored path does not exist as written, so a
    file with an undecodable name can still be found again.
    """
    return _ESCAPED_BYTE.sub(lambda m: chr(0xDC00 + int(m.group(1), 16)), value)
