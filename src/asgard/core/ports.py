"""Interfaces the core depends on. Implementations live in other packages.

Keeping the protocol here lets ``asgard.platform`` depend on ``asgard.core``
(for the data models) without the core importing platform code.
"""

from __future__ import annotations

import os
from typing import BinaryIO, Protocol

from asgard.core.models import FileMetadata


class PlatformAdapter(Protocol):
    """Operating-system specific file access."""

    @property
    def name(self) -> str:
        """Short platform name, e.g. ``"linux"`` or ``"windows"``."""
        ...

    def read_metadata(self, path: str, st: os.stat_result) -> FileMetadata:
        """Build :class:`FileMetadata` for ``path`` from an ``lstat`` result.

        Must not modify the file. Unsupported fields are ``None`` and listed in
        ``FileMetadata.unsupported``.
        """
        ...

    def open_readonly(self, path: str) -> BinaryIO:
        """Open ``path`` for binary reading only, avoiding side effects where the OS allows."""
        ...
