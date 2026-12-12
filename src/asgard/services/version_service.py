"""Software version comparison workflow (module B) with persistence and sealing.

One comparison produces two sealed VERSION_COMPARE runs:

* the **old snapshot** run (``parameters.role = "old_snapshot"``) holds the
  file records, PE details and signature results of the old version;
* the **comparison** run (``role = "comparison"``) holds the new version's
  records, the change items against the old snapshot and a
  ``version_comparisons`` row with the PE differences.

Two runs are needed because a run holds one record per path.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from asgard.core.diff_engine import CompareOptions
from asgard.core.enums import ChangeType, RunStatus, RunType
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.walker import ScanOptions
from asgard.modules.metadata import detect_mime
from asgard.modules.version_compare import VersionComparator, VersionComparison
from asgard.modules.version_compare.comparator import SnapshotScan
from asgard.platform import get_platform_adapter
from asgard.services.runner import RunOutcome, WorkResult, execute_run
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import (
    ChangeItemRepository,
    FileRecordRepository,
    PeInfoRepository,
    SignatureRepository,
    VersionComparisonRepository,
)

SignatureChecker = Callable[[str], Mapping[str, Any]]
"""Callable returning a signature row (see ``SignatureResult.as_row``) for a PE path."""


@dataclass(frozen=True, slots=True)
class VersionOutcome:
    """Both runs of a comparison; ``comparison`` is ``None`` when it did not complete."""

    old_run: RunOutcome
    run: RunOutcome | None
    comparison: VersionComparison | None
    signatures: dict[str, dict[str, Mapping[str, Any]]] = field(default_factory=dict)


def _scan_summary(snap: SnapshotScan) -> dict[str, Any]:
    s = snap.summary
    return {
        "files": s.files, "directories": s.directories, "errors": s.errors,
        "skipped": s.skipped, "bytes_hashed": s.bytes_hashed,
        "pe_files": len(snap.pe), "pe_errors": len(snap.pe_errors),
    }  # fmt: skip


class VersionCompareService:
    """Compare two application versions and keep the result as sealed runs."""

    def __init__(
        self,
        db: Database,
        adapter: PlatformAdapter | None = None,
        scan_options: ScanOptions | None = None,
        compare_options: CompareOptions | None = None,
        signature_checker: SignatureChecker | None = None,
    ) -> None:
        self._db = db
        base = scan_options or ScanOptions()
        if base.mime_detector is None:
            base = ScanOptions(
                base.algorithms, base.symlink_policy, base.exclude_patterns,
                base.hash_files, detect_mime,
            )  # fmt: skip
        self._comparator = VersionComparator(
            adapter or get_platform_adapter(), base, compare_options
        )
        self._check_signature = signature_checker

    def compare(
        self,
        old_root: str | os.PathLike[str],
        new_root: str | os.PathLike[str],
        *,
        old_label: str | None = None,
        new_label: str | None = None,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> VersionOutcome:
        """Scan both versions, compare them and store everything."""
        old_path = os.path.abspath(os.fspath(old_root))
        new_path = os.path.abspath(os.fspath(new_root))
        for path in (old_path, new_path):
            if not os.path.exists(path):
                raise ValueError(f"{path} does not exist")
        if os.path.normcase(old_path) == os.path.normcase(new_path):
            raise ValueError("choose two different locations")
        old_label = (old_label or "").strip() or None
        new_label = (new_label or "").strip() or None
        opts = self._comparator.scan_options
        common = {
            "algorithms": [a.value for a in opts.algorithms],
            "symlink_policy": opts.symlink_policy.value,
            "exclude_patterns": list(opts.exclude_patterns),
            "compare_metadata_fields": list(self._comparator.compare_options.metadata_fields),
            "old_root": old_path, "new_root": new_path,
            "old_label": old_label, "new_label": new_label,
            "signatures_checked": self._check_signature is not None,
        }  # fmt: skip
        signatures: dict[str, dict[str, Mapping[str, Any]]] = {"old": {}, "new": {}}
        holder: dict[str, SnapshotScan] = {}

        def snapshot_work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            snap = self._comparator.scan(old_path, cancel=cancel, progress=progress)
            holder["old"] = snap
            signatures["old"] = self._store_snapshot(run_id, snap, cancel)
            summary = _scan_summary(snap)
            return WorkResult(summary, summary["errors"] > 0 or summary["pe_errors"] > 0)

        old_outcome = execute_run(
            self._db, RunType.VERSION_COMPARE, old_path, opts.algorithms,
            {**common, "role": "old_snapshot"}, snapshot_work,
        )  # fmt: skip
        if old_outcome.status is RunStatus.CANCELLED or "old" not in holder:
            return VersionOutcome(old_outcome, None, None, signatures)
        old_snap = holder["old"]
        result: dict[str, VersionComparison] = {}

        def compare_work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            new_snap = self._comparator.scan(new_path, cancel=cancel, progress=progress)
            signatures["new"] = self._store_snapshot(run_id, new_snap, cancel)
            comparison = self._comparator.compare(old_snap, new_snap)
            result["comparison"] = comparison
            ChangeItemRepository(self._db).add_many(
                run_id, old_outcome.run_id, comparison.comparison.items
            )
            sig_changes = {
                path: {"old": signatures["old"].get(path, {}).get("status"),
                       "new": signatures["new"].get(path, {}).get("status")}
                for path in sorted(set(signatures["old"]) | set(signatures["new"]))
                if signatures["old"].get(path, {}).get("status")
                != signatures["new"].get(path, {}).get("status")
            }  # fmt: skip
            summary = {
                **comparison.summary(),
                "old_scan": _scan_summary(old_snap),
                "new_scan": _scan_summary(new_snap),
                "signature_changes": len(sig_changes),
            }
            VersionComparisonRepository(self._db).add(
                run_id, old_path, new_path, old_label, new_label,
                {**summary, "pe_diffs": comparison.pe_diffs,
                 "pe_errors": {"old": {p: list(e) for p, e in old_snap.pe_errors.items()},
                               "new": {p: list(e) for p, e in new_snap.pe_errors.items()}},
                 "signature_changes": sig_changes},
            )  # fmt: skip
            errors = comparison.comparison.counts.get(ChangeType.ERROR, 0)
            return WorkResult(summary, errors > 0 or summary["pe_errors"] > 0)

        outcome = execute_run(
            self._db, RunType.VERSION_COMPARE, new_path, opts.algorithms,
            {**common, "role": "comparison", "old_snapshot_run_id": old_outcome.run_id},
            compare_work,
        )  # fmt: skip
        return VersionOutcome(old_outcome, outcome, result.get("comparison"), signatures)

    def _store_snapshot(
        self, run_id: str, snap: SnapshotScan, cancel: CancellationToken | None
    ) -> dict[str, Mapping[str, Any]]:
        """Persist records, PE details and (optionally) signature results of one version."""
        FileRecordRepository(self._db, AuditLog(self._db)).add_many(run_id, snap.records)
        PeInfoRepository(self._db).add_many(
            run_id, {path: info.as_dict() for path, info in snap.pe.items()}
        )
        found: dict[str, Mapping[str, Any]] = {}
        if self._check_signature is not None:
            for path in sorted(snap.pe):
                if cancel is not None:
                    cancel.raise_if_cancelled()
                found[path] = self._check_signature(snap.full_path(path))
            SignatureRepository(self._db).add_many(run_id, found)
        return found
