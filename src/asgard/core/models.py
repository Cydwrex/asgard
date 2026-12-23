"""Plain data structures exchanged between modules. No I/O happens here."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from asgard.core.enums import EntryType, HashAlgorithm, ReadStatus


@dataclass(frozen=True, slots=True)
class FileMetadata:
    """File-system metadata as reported by the platform adapter.

    A value of ``None`` means "not available"; the field name is then listed in
    ``unsupported`` with the reason in ``notes``. Timestamps are nanoseconds
    since the Unix epoch, UTC.

    Platform caveats (also shown to the user):
    * ``ctime_ns`` is the *inode change time* on Linux and is not provided on
      Windows (where Python's legacy ``st_ctime`` meant creation time).
    * ``birthtime_ns`` is creation time: always on Windows, on Linux only when
      ``statx`` and the file system support it.
    * ``atime_ns`` is unreliable on both systems (``relatime``/``noatime``,
      disabled or delayed NTFS last-access updates).
    """

    size: int
    mtime_ns: int
    atime_ns: int | None
    ctime_ns: int | None
    birthtime_ns: int | None
    mode: int | None
    uid: int | None
    gid: int | None
    owner: str | None
    group: str | None
    readonly: bool | None
    unsupported: tuple[str, ...] = ()
    notes: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class FileRecord:
    """State of one file-system entry at scan time.

    ``rel_path`` always uses ``/`` as separator so snapshots taken on Windows
    and Linux compare correctly.
    """

    rel_path: str
    entry_type: EntryType
    read_status: ReadStatus
    metadata: FileMetadata | None = None
    hashes: Mapping[HashAlgorithm, str] = field(default_factory=dict)
    symlink_target: str | None = None
    mime_type: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    # The name as the file system spells it, kept only when it differs from
    # ``rel_path`` (a name that is not valid Unicode, see asgard.core.text).
    raw_rel_path: str | None = field(default=None, compare=False, repr=False)

    @property
    def is_ok(self) -> bool:
        """True only if the entry was read completely and without error."""
        return self.read_status is ReadStatus.OK

    @property
    def fs_rel_path(self) -> str:
        """Relative path to open the entry again during the same analysis."""
        return self.raw_rel_path or self.rel_path


@dataclass(frozen=True, slots=True)
class ScanSummary:
    """Counters collected while walking a tree."""

    files: int = 0
    directories: int = 0
    symlinks: int = 0
    errors: int = 0
    skipped: int = 0
    bytes_hashed: int = 0
