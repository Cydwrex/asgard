"""Windows platform adapter.

* Creation time comes from ``st_birthtime_ns`` (Python 3.12+).
* ``ctime_ns`` is reported as unsupported: Windows has no inode change time in
  ``os.stat`` and Python's legacy ``st_ctime`` meant creation time, which would
  be confusing next to Linux values.
* POSIX mode bits are synthetic on Windows, so only the read-only attribute is
  reported (``mode``/``uid``/``gid``/``group`` are unsupported). Full ACL
  comparison is out of scope for version 1.
* The owner account is resolved with pywin32 when it is installed
  (``pip install asgard[windows]``); otherwise it is reported as unsupported.
* Files in use by another process may refuse to open (sharing violation);
  the walker records these as ``FILE_LOCKED`` errors.

NOTE: this module is unit-tested on Linux with simulated stat results only.
It still has to be verified on a real Windows 10/11 machine.
"""

from __future__ import annotations

import os
from typing import Any, BinaryIO

from asgard.core.models import FileMetadata
from asgard.platform.base import basic_open_readonly

FILE_ATTRIBUTE_READONLY = 0x1


def _owner_via_pywin32(path: str) -> str | None:
    """Return ``DOMAIN\\user`` owning ``path``; ``None`` if pywin32 is missing or lookup fails."""
    try:
        import win32security
    except ImportError:
        return None
    try:
        sd = win32security.GetFileSecurity(path, win32security.OWNER_SECURITY_INFORMATION)
        sid = sd.GetSecurityDescriptorOwner()
        name, domain, _kind = win32security.LookupAccountSid(None, sid)
    except Exception:  # pywintypes.error and friends; ownership is best effort
        return None
    return f"{domain}\\{name}" if domain else str(name)


class WindowsAdapter:
    """Platform adapter for Windows 10/11."""

    name = "windows"

    def __init__(self, owner_lookup: Any = _owner_via_pywin32) -> None:
        self._owner_lookup = owner_lookup

    def read_metadata(self, path: str, st: os.stat_result) -> FileMetadata:
        """Build metadata from an ``lstat`` result."""
        unsupported = ["ctime_ns", "mode", "uid", "gid", "group"]
        notes: dict[str, str] = {
            "ctime_ns": "Windows does not expose an inode change time",
            "mode": "POSIX permissions do not exist on Windows; see readonly and owner",
            "atime_ns": "NTFS last-access updates are often disabled or delayed",
        }
        birth = getattr(st, "st_birthtime_ns", None)
        if birth is None:
            unsupported.append("birthtime_ns")
            notes["birthtime_ns"] = "creation time requires Python 3.12+"
        attributes = getattr(st, "st_file_attributes", None)
        readonly = None if attributes is None else bool(attributes & FILE_ATTRIBUTE_READONLY)
        if readonly is None:
            unsupported.append("readonly")
        owner = self._owner_lookup(path)
        if owner is None:
            unsupported.append("owner")
            notes["owner"] = "owner lookup needs pywin32 (pip install asgard[windows])"
        return FileMetadata(
            size=st.st_size,
            mtime_ns=st.st_mtime_ns,
            atime_ns=st.st_atime_ns,
            ctime_ns=None,
            birthtime_ns=birth,
            mode=None,
            uid=None,
            gid=None,
            owner=owner,
            group=None,
            readonly=readonly,
            unsupported=tuple(unsupported),
            notes=notes,
        )

    def open_readonly(self, path: str) -> BinaryIO:
        """Open read-only in binary mode (``O_RDONLY | O_BINARY``)."""
        return basic_open_readonly(path)
