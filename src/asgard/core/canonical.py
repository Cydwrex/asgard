"""Canonical serialisation and hashing helpers used for tamper-evidence.

The same input must always produce the same bytes on every platform, so the
encoding rules here are part of the on-disk format and must not change.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from asgard.core.text import safe_value

GENESIS_HASH = "0" * 64


def canonical_json(value: Any) -> str:
    """Serialise ``value`` deterministically: sorted keys, no whitespace, UTF-8 text.

    NaN and infinity are rejected because they have no portable JSON form.
    Strings that are not valid Unicode (lone surrogates from undecodable file
    names) are escaped by :func:`asgard.core.text.safe_value`; valid text is
    unchanged, so existing hashes stay the same.
    """
    return json.dumps(
        safe_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_hex(data: str | bytes) -> str:
    """Return the lowercase hex SHA-256 of ``data`` (text is encoded as UTF-8)."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def hash_mapping(value: dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON form of a mapping (used for row hashes)."""
    return sha256_hex(canonical_json(value))
