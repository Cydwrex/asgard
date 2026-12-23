"""Shared helpers for platform adapters."""

from __future__ import annotations

import errno
import os
import stat
from typing import BinaryIO

from asgard.core.errors import NotRegularFileError

__all__ = ["NotRegularFileError", "basic_open_readonly"]

_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)  # POSIX only
_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)  # POSIX only


def basic_open_readonly(path: str, extra_flags: int = 0) -> BinaryIO:
    """Open the regular file ``path`` read-only in binary mode using ``os.open`` flags.

    ``O_BINARY`` is added where it exists (Windows) so no newline translation
    can happen. Where the system has them, ``O_NOFOLLOW`` refuses a symbolic
    link in the last path component and ``O_NONBLOCK`` keeps a FIFO from
    blocking the open; the opened object must then be a regular file. So a file
    swapped for a link or FIFO after it was listed is never followed or waited on.
    Raises :class:`NotRegularFileError` for anything that is not a regular file.
    """
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | _NOFOLLOW | _NONBLOCK | extra_flags
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP and _NOFOLLOW:
            raise NotRegularFileError(exc.errno, "path is a symbolic link", path) from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotRegularFileError(errno.EINVAL, "not a regular file", path)
        return os.fdopen(fd, "rb", buffering=0)
    except BaseException:
        os.close(fd)
        raise
