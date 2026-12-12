"""Module A: scan a tree and compare it with a baseline.

The module is pure analysis: it returns records and comparison results and
never touches the database. Persisting, auditing and sealing happen in
:mod:`asgard.services.integrity_service`.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator

from asgard.core.canonical import canonical_json, sha256_hex
from asgard.core.diff_engine import CompareOptions, ComparisonResult, compare_snapshots
from asgard.core.enums import HashAlgorithm
from asgard.core.models import FileRecord, ScanSummary
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.walker import ScanOptions, TreeScanner


def manifest_digest(records: Iterable[FileRecord]) -> str:
    """Digest of a baseline's content: path, type, status, size and hashes of every entry.

    Two scans of an unchanged tree give the same digest; metadata such as
    timestamps is deliberately excluded.
    """
    rows = sorted(
        [
            r.rel_path,
            r.entry_type.value,
            r.read_status.value,
            None if r.metadata is None else r.metadata.size,
            {a.value: h for a, h in r.hashes.items()},
            r.symlink_target,
        ]
        for r in records
    )
    return sha256_hex(canonical_json(rows))


class IntegrityAnalyzer:
    """Scans (content hashes always on) and compares snapshots."""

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
            hash_files=True,  # integrity needs content hashes
            mime_detector=base.mime_detector,
        ).normalised()
        self.compare_options = compare_options or CompareOptions()
        self._adapter = adapter
        self._scanner: TreeScanner | None = None

    @property
    def algorithms(self) -> tuple[HashAlgorithm, ...]:
        """Hash algorithms used for scanning."""
        return self.scan_options.algorithms

    def scan(
        self,
        root: str | os.PathLike[str],
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> Iterator[FileRecord]:
        """Stream records for ``root``; :attr:`summary` is valid afterwards."""
        self._scanner = TreeScanner(
            self._adapter, self.scan_options, cancel=cancel, progress=progress
        )
        yield from self._scanner.scan(root)

    @property
    def summary(self) -> ScanSummary:
        """Counters of the last scan."""
        return self._scanner.summary if self._scanner else ScanSummary()

    def compare(
        self, baseline: Iterable[FileRecord], current: Iterable[FileRecord]
    ) -> ComparisonResult:
        """Classify every path of ``baseline`` and ``current``."""
        return compare_snapshots(baseline, current, self.compare_options)
