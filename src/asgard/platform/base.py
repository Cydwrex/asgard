"""Shared helpers for platform adapters."""

from __future__ import annotations

import os
from typing import BinaryIO


def basic_open_readonly(path: str, extra_flags: int = 0) -> BinaryIO:
    """Open ``path`` read-only in binary mode using ``os.open`` flags.

    ``O_BINARY`` is added where it exists (Windows) so no newline translation
    can happen.
    """
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | extra_flags
    fd = os.open(path, flags)
    try:
        return os.fdopen(fd, "rb", buffering=0)
    except Exception:
        os.close(fd)
        raise
