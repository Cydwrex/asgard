"""Compare two versions of an application: file tree diff plus PE structure diff.

Both folders are scanned read-only with the shared walker and classified by
the shared diff engine (same rules as module A). PE files are parsed in both
versions; for modified PE files the structural differences are listed.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from asgard.core.diff_engine import CompareOptions, ComparisonResult, compare_snapshots
from asgard.core.enums import ChangeType, EntryType, HashAlgorithm
from asgard.core.errors import FileAccessError
from asgard.core.models import FileRecord, ScanSummary
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.walker import ScanOptions, TreeScanner
from asgard.modules.version_compare.pe_analyzer import PEInfo, analyze_pe, diff_pe, looks_like_pe


@dataclass(frozen=True, slots=True)
class SnapshotScan:
    """One scanned version: records, counters and PE details."""

    root: str
    records: list[FileRecord]
    summary: ScanSummary
    pe: dict[str, PEInfo] = field(default_factory=dict)
    pe_errors: dict[str, tuple[str, str]] = field(default_factory=dict)

    def full_path(self, rel_path: str) -> str:
        """Absolute path of a record (the root itself when a single file was scanned)."""
        if not os.path.isdir(self.root):
            return self.root
        if "\\" in rel_path:  # maybe an escaped name: open the real one
            rel_path = next(
                (r.fs_rel_path for r in self.records if r.rel_path == rel_path), rel_path
            )
        return os.path.join(self.root, *rel_path.split("/"))


@dataclass(frozen=True, slots=True)
class VersionComparison:
    """Result of comparing two versions."""

    old: SnapshotScan
    new: SnapshotScan
    comparison: ComparisonResult
    pe_diffs: dict[str, list[dict[str, Any]]]

    def summary(self) -> dict[str, Any]:
        """Counts for the run summary."""
        return {
            "changes": {t.value: n for t, n in self.comparison.counts.items()},
            "pe_files": {"old": len(self.old.pe), "new": len(self.new.pe)},
            "pe_modified": len(self.pe_diffs),
            "pe_errors": len(self.old.pe_errors) + len(self.new.pe_errors),
        }


class VersionComparator:
    """Scans versions and compares them. Pure analysis: no database access."""

    def __init__(
        self,
        adapter: PlatformAdapter,
        scan_options: ScanOptions | None = None,
        compare_options: CompareOptions | None = None,
    ) -> None:
        base = scan_options or ScanOptions()
        self.scan_options = ScanOptions(
            algorithms=base.algorithms,
            symlink_policy=base.symlink_policy,
            exclude_patterns=base.exclude_patterns,
            hash_files=True,
            mime_detector=base.mime_detector,
        ).normalised()
        # Two installed versions never share timestamps or owners, so by default only
        # content is compared; callers may pass metadata fields explicitly.
        self.compare_options = compare_options or CompareOptions(metadata_fields=())
        self._adapter = adapter

    @property
    def algorithms(self) -> tuple[HashAlgorithm, ...]:
        """Hash algorithms used for scanning."""
        return self.scan_options.algorithms

    def scan(
        self,
        root: str,
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
        on_pe: Callable[[str], None] | None = None,
    ) -> SnapshotScan:
        """Scan ``root`` and parse every PE file in it."""
        scanner = TreeScanner(self._adapter, self.scan_options, cancel=cancel, progress=progress)
        records = list(scanner.scan(root))
        snap = SnapshotScan(os.path.abspath(root), records, scanner.summary)
        for rec in records:
            if rec.entry_type is not EntryType.FILE or not rec.is_ok:
                continue
            if not looks_like_pe(rec.rel_path, rec.mime_type):
                continue
            if cancel is not None:
                cancel.raise_if_cancelled()
            if on_pe is not None:
                on_pe(rec.rel_path)
            try:
                info = analyze_pe(self._adapter, snap.full_path(rec.rel_path))
            except FileAccessError as exc:
                if exc.code != "NOT_PE":  # a .dll that is not a PE is simply not a PE
                    snap.pe_errors[rec.rel_path] = (exc.code, exc.message)
                continue
            recorded = rec.hashes.get(HashAlgorithm.SHA256)
            if recorded is not None and recorded != info.file_sha256:
                snap.pe_errors[rec.rel_path] = (
                    "CHANGED_DURING_READ", "file changed between hashing and PE parsing"
                )  # fmt: skip
                continue
            snap.pe[rec.rel_path] = info
        return snap

    def compare(self, old: SnapshotScan, new: SnapshotScan) -> VersionComparison:
        """Classify every path and diff the structure of modified PE files."""
        result = compare_snapshots(old.records, new.records, self.compare_options)
        pe_diffs: dict[str, list[dict[str, Any]]] = {}
        for item in result.items:
            if item.change_type is not ChangeType.MODIFIED:
                continue
            a, b = old.pe.get(item.rel_path), new.pe.get(item.rel_path)
            if a is not None and b is not None:
                pe_diffs[item.rel_path] = diff_pe(a, b)
        return VersionComparison(old, new, result, pe_diffs)
