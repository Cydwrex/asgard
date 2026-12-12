"""Linux (POSIX) platform adapter.

* Owner and group names come from :mod:`pwd` / :mod:`grp`.
* Creation (birth) time is read with the ``statx`` system call through
  ``ctypes`` because Python's ``os.stat`` does not expose it on Linux. It is
  only available with glibc >= 2.28, kernel >= 4.11 and a file system that
  records it (ext4, btrfs, xfs, ...). Otherwise it is reported as unsupported.
* Files are opened with ``O_NOATIME`` when the kernel allows it (the caller
  must own the file or have CAP_FOWNER), so hashing does not update the
  access time. If that is refused, a normal read-only open is used and
  ``atime`` may change: this is documented as a known limitation.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import stat
import sys
from functools import lru_cache
from typing import BinaryIO

from asgard.core.models import FileMetadata
from asgard.platform.base import basic_open_readonly

_AT_FDCWD = -100
_AT_SYMLINK_NOFOLLOW = 0x100
_STATX_BTIME = 0x800


class _StatxTimestamp(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_nsec", ctypes.c_uint32),
        ("_reserved", ctypes.c_int32),
    ]


class _Statx(ctypes.Structure):
    _fields_ = [
        ("stx_mask", ctypes.c_uint32),
        ("stx_blksize", ctypes.c_uint32),
        ("stx_attributes", ctypes.c_uint64),
        ("stx_nlink", ctypes.c_uint32),
        ("stx_uid", ctypes.c_uint32),
        ("stx_gid", ctypes.c_uint32),
        ("stx_mode", ctypes.c_uint16),
        ("_spare0", ctypes.c_uint16),
        ("stx_ino", ctypes.c_uint64),
        ("stx_size", ctypes.c_uint64),
        ("stx_blocks", ctypes.c_uint64),
        ("stx_attributes_mask", ctypes.c_uint64),
        ("stx_atime", _StatxTimestamp),
        ("stx_btime", _StatxTimestamp),
        ("stx_ctime", _StatxTimestamp),
        ("stx_mtime", _StatxTimestamp),
        ("_rest", ctypes.c_uint8 * 144),  # remaining fields + spare, total 256 bytes
    ]


@lru_cache(maxsize=1)
def _statx_function() -> ctypes._CFuncPtr | None:  # type: ignore[name-defined]
    libc_name = ctypes.util.find_library("c")
    if not libc_name:
        return None
    try:
        libc = ctypes.CDLL(libc_name, use_errno=True)
        func = libc.statx
    except (OSError, AttributeError):
        return None
    func.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.POINTER(_Statx),
    ]
    func.restype = ctypes.c_int
    return func


def read_birthtime_ns(path: str) -> int | None:
    """Return the creation time in ns via ``statx``, or ``None`` if not available."""
    func = _statx_function()
    if func is None:
        return None
    buf = _Statx()
    rc = func(_AT_FDCWD, os.fsencode(path), _AT_SYMLINK_NOFOLLOW, _STATX_BTIME, ctypes.byref(buf))
    if rc != 0 or not (buf.stx_mask & _STATX_BTIME):
        return None
    return int(buf.stx_btime.tv_sec) * 1_000_000_000 + int(buf.stx_btime.tv_nsec)


@lru_cache(maxsize=4096)
def _user_name(uid: int) -> str | None:
    if sys.platform == "win32":  # pwd does not exist on Windows (keeps mypy happy there)
        return None
    try:
        import pwd

        return pwd.getpwuid(uid).pw_name
    except (KeyError, ImportError):
        return None


@lru_cache(maxsize=4096)
def _group_name(gid: int) -> str | None:
    if sys.platform == "win32":  # grp does not exist on Windows
        return None
    try:
        import grp

        return grp.getgrgid(gid).gr_name
    except (KeyError, ImportError):
        return None


class LinuxAdapter:
    """Platform adapter for Linux and other POSIX systems."""

    name = "linux"

    def read_metadata(self, path: str, st: os.stat_result) -> FileMetadata:
        """Build metadata from an ``lstat`` result plus ``statx`` birth time."""
        unsupported: list[str] = []
        notes: dict[str, str] = {
            "ctime_ns": "Linux ctime is the inode change time, not the creation time",
            "atime_ns": "access time depends on mount options (relatime/noatime)",
        }
        birth = read_birthtime_ns(path)
        if birth is None:
            unsupported.append("birthtime_ns")
            notes["birthtime_ns"] = "creation time not provided by statx/file system"
        owner = _user_name(st.st_uid)
        group = _group_name(st.st_gid)
        return FileMetadata(
            size=st.st_size,
            mtime_ns=st.st_mtime_ns,
            atime_ns=st.st_atime_ns,
            ctime_ns=st.st_ctime_ns,
            birthtime_ns=birth,
            mode=stat.S_IMODE(st.st_mode),
            uid=st.st_uid,
            gid=st.st_gid,
            owner=owner,
            group=group,
            readonly=not (st.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)),
            unsupported=tuple(unsupported),
            notes=notes,
        )

    def open_readonly(self, path: str) -> BinaryIO:
        """Open read-only, trying ``O_NOATIME`` first."""
        noatime = getattr(os, "O_NOATIME", 0)
        if noatime:
            try:
                return basic_open_readonly(path, noatime)
            except PermissionError:
                pass  # O_NOATIME needs ownership; fall back to a plain read-only open
        return basic_open_readonly(path)
