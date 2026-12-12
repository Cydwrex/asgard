"""Module E: collect a readable metadata report for files.

The report combines the scan record (hashes, size, timestamps, permissions,
ownership) with the MIME type and the platform caveats for every field.
File version / vendor information of PE files is added in phase 6 (it needs
``pefile``); until then ``version_info`` is ``None`` with an explicit note.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from asgard.core.enums import EntryType, HashAlgorithm, ReadStatus
from asgard.core.models import FileMetadata, FileRecord
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.timeutil import ns_to_iso
from asgard.core.walker import ScanOptions, TreeScanner
from asgard.modules.metadata.mime import MimeResult, sniff

VERSION_INFO_NOTE = "version information exists only in Windows program files (EXE/DLL)"


@dataclass(frozen=True, slots=True)
class MetadataReport:
    """Everything Asgard knows about one entry, ready for display or export."""

    rel_path: str
    name: str
    extension: str
    entry_type: EntryType
    read_status: ReadStatus
    size: int | None
    mime_type: str | None
    mime_source: str
    hashes: Mapping[HashAlgorithm, str]
    timestamps: Mapping[str, str | None]
    permissions: str | None
    owner: str | None
    group: str | None
    readonly: bool | None
    symlink_target: str | None
    version_info: Mapping[str, str] | None
    unsupported: tuple[str, ...]
    notes: Mapping[str, str] = field(default_factory=dict)
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        """Plain mapping for JSON/CSV export."""
        return {
            "rel_path": self.rel_path,
            "name": self.name,
            "extension": self.extension,
            "entry_type": self.entry_type.value,
            "read_status": self.read_status.value,
            "size": self.size,
            "mime_type": self.mime_type,
            "mime_source": self.mime_source,
            "hashes": {a.value: h for a, h in self.hashes.items()},
            "timestamps": dict(self.timestamps),
            "permissions": self.permissions,
            "owner": self.owner,
            "group": self.group,
            "readonly": self.readonly,
            "symlink_target": self.symlink_target,
            "version_info": None if self.version_info is None else dict(self.version_info),
            "unsupported": list(self.unsupported),
            "notes": dict(self.notes),
            "error": self.error,
        }


def _permissions(meta: FileMetadata | None, entry_type: EntryType) -> str | None:
    """``-rw-r--r--`` style string where POSIX mode bits exist."""
    if meta is None or meta.mode is None:
        return None
    kind = {
        EntryType.DIRECTORY: stat.S_IFDIR,
        EntryType.SYMLINK: stat.S_IFLNK,
        EntryType.FILE: stat.S_IFREG,
    }.get(entry_type, 0)
    return stat.filemode(kind | meta.mode)


def build_report(record: FileRecord, mime: MimeResult | None = None) -> MetadataReport:
    """Turn a scan record into a :class:`MetadataReport`."""
    meta = record.metadata
    name = record.rel_path.rstrip("/").rsplit("/", 1)[-1]
    extension = os.path.splitext(name)[1].lower() if record.entry_type is EntryType.FILE else ""
    timestamps = {
        "modified": ns_to_iso(meta.mtime_ns) if meta else None,
        "accessed": ns_to_iso(meta.atime_ns) if meta else None,
        "changed": ns_to_iso(meta.ctime_ns) if meta else None,
        "created": ns_to_iso(meta.birthtime_ns) if meta else None,
    }
    notes = dict(meta.notes) if meta else {}
    if record.entry_type is EntryType.FILE:
        notes["version_info"] = VERSION_INFO_NOTE
    if mime is None:
        mime = MimeResult(record.mime_type, "content" if record.mime_type else "unknown")
    error = None
    if record.read_status is not ReadStatus.OK:
        error = f"{record.error_code}: {record.error_message}"
    return MetadataReport(
        rel_path=record.rel_path,
        name=name,
        extension=extension,
        entry_type=record.entry_type,
        read_status=record.read_status,
        size=meta.size if meta else None,
        mime_type=mime.mime_type if record.entry_type is EntryType.FILE else None,
        mime_source=mime.source if record.entry_type is EntryType.FILE else "not_applicable",
        hashes=dict(record.hashes),
        timestamps=timestamps,
        permissions=_permissions(meta, record.entry_type),
        owner=meta.owner if meta else None,
        group=meta.group if meta else None,
        readonly=meta.readonly if meta else None,
        symlink_target=record.symlink_target,
        version_info=None,
        unsupported=meta.unsupported if meta else (),
        notes=notes,
        error=error,
    )


class MetadataAnalyzer:
    """Scans a file or tree read-only and produces records plus reports."""

    def __init__(self, adapter: PlatformAdapter, options: ScanOptions | None = None) -> None:
        self._adapter = adapter
        self._last_mime: MimeResult | None = None
        base = options or ScanOptions()
        self.options = ScanOptions(
            algorithms=base.algorithms,
            symlink_policy=base.symlink_policy,
            exclude_patterns=base.exclude_patterns,
            hash_files=base.hash_files,
            mime_detector=self._remember_mime,
        )

    def _remember_mime(self, head: bytes, name: str) -> str | None:
        self._last_mime = sniff(head, name)
        return self._last_mime.mime_type

    def analyze(
        self,
        path: str | os.PathLike[str],
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> tuple[list[FileRecord], list[MetadataReport]]:
        """Analyse ``path`` (a file or a directory tree)."""
        scanner = TreeScanner(self._adapter, self.options, cancel=cancel, progress=progress)
        records: list[FileRecord] = []
        reports: list[MetadataReport] = []
        for record in scanner.scan(path):
            # The detector runs while this record is examined, just before it is yielded.
            mime, self._last_mime = self._last_mime, None
            records.append(record)
            reports.append(build_report(record, mime if record.mime_type else None))
        return records, reports
