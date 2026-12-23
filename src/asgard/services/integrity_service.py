"""File Integrity workflows: create a baseline, compare a tree with a baseline."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from asgard.core.diff_engine import CompareOptions, ComparisonResult
from asgard.core.enums import ChangeType, HashAlgorithm, RunStatus, RunType, SymlinkPolicy
from asgard.core.errors import IntegrityViolationError
from asgard.core.models import FileRecord, ScanSummary
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.session import AnalysisSession
from asgard.core.timeutil import utc_now_iso
from asgard.core.walker import ScanOptions
from asgard.modules.integrity import IntegrityAnalyzer, manifest_digest
from asgard.modules.metadata import detect_mime
from asgard.platform import get_platform_adapter
from asgard.services.runner import RunOutcome, WorkResult, execute_run
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import (
    BaselineRepository,
    BaselineRow,
    ChangeItemRepository,
    FileRecordRepository,
    RunRepository,
)
from asgard.storage.verify import verify_run


@dataclass(frozen=True, slots=True)
class BaselineOutcome:
    """Result of :meth:`IntegrityService.create_baseline`."""

    run: RunOutcome
    baseline_id: int | None  # None when the scan was cancelled before completion


@dataclass(frozen=True, slots=True)
class CompareOutcome:
    """Result of :meth:`IntegrityService.compare_with_baseline`."""

    run: RunOutcome
    baseline_run_id: str
    comparison: ComparisonResult | None  # None when cancelled
    counts: dict[ChangeType, int] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class CheckOutcome:
    """Result of :meth:`IntegrityService.check_baseline`."""

    comparison: ComparisonResult
    run: RunOutcome | None  # None: nothing worth recording


def _summary_dict(summary: ScanSummary) -> dict[str, int]:
    return {
        "files": summary.files,
        "directories": summary.directories,
        "symlinks": summary.symlinks,
        "errors": summary.errors,
        "skipped": summary.skipped,
        "bytes_hashed": summary.bytes_hashed,
    }


def _scan_parameters(options: ScanOptions, compare: CompareOptions) -> dict[str, Any]:
    return {
        "algorithms": [a.value for a in options.algorithms],
        "symlink_policy": options.symlink_policy.value,
        "exclude_patterns": list(options.exclude_patterns),
        "compare_metadata_fields": list(compare.metadata_fields),
        "time_tolerance_ns": compare.time_tolerance_ns,
    }


class IntegrityService:
    """Module A workflows with persistence, audit trail and sealing."""

    def __init__(
        self,
        db: Database,
        adapter: PlatformAdapter | None = None,
        scan_options: ScanOptions | None = None,
        compare_options: CompareOptions | None = None,
    ) -> None:
        self._db = db
        self._adapter = adapter or get_platform_adapter()
        # Module E's MIME sniffer is injected here so module A never imports module E.
        self._scan_options = replace(scan_options or ScanOptions(), mime_detector=detect_mime)
        self._compare_options = compare_options or CompareOptions()
        self._audit = AuditLog(db)

    # --------------------------------------------------------------- baseline

    def create_baseline(
        self,
        root: str | os.PathLike[str],
        name: str,
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
        session: AnalysisSession | None = None,
    ) -> BaselineOutcome:
        """Scan ``root`` and store the result as a sealed, named baseline."""
        if not name.strip():
            raise ValueError("a baseline needs a name")
        root_path = os.path.abspath(os.fspath(root))
        analyzer = IntegrityAnalyzer(self._adapter, self._scan_options, self._compare_options)
        params = {"name": name, **_scan_parameters(analyzer.scan_options, self._compare_options)}
        baseline_ids: list[int] = []

        def work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            records: list[FileRecord] = []

            def stream() -> Any:
                for rec in analyzer.scan(root_path, cancel=cancel, progress=progress):
                    records.append(rec)
                    partial.update(_summary_dict(analyzer.summary))
                    yield rec

            FileRecordRepository(self._db, self._audit).add_many(run_id, stream())
            summary = _summary_dict(analyzer.summary)
            baseline_ids.append(
                BaselineRepository(self._db).add(
                    run_id,
                    name,
                    root_path,
                    analyzer.algorithms,
                    len(records),
                    manifest_digest(records),
                )
            )
            return WorkResult(summary, had_errors=summary["errors"] > 0)

        outcome = execute_run(
            self._db, RunType.BASELINE, root_path, analyzer.algorithms, params, work,
            session=session,
        )  # fmt: skip
        return BaselineOutcome(outcome, baseline_ids[0] if baseline_ids else None)

    def list_baselines(self) -> list[BaselineRow]:
        """All stored baselines, newest first."""
        return BaselineRepository(self._db).list()

    # ---------------------------------------------------------------- compare

    def load_baseline(self, baseline_run_id: str) -> tuple[BaselineRow, list[FileRecord]]:
        """A finished baseline that passes its integrity check, with its records."""
        baseline = BaselineRepository(self._db).get_by_run(baseline_run_id)
        if baseline is None:
            raise IntegrityViolationError(f"run {baseline_run_id} is not a baseline")
        if baseline.run_status not in (RunStatus.COMPLETED, RunStatus.COMPLETED_WITH_ERRORS):
            raise IntegrityViolationError(
                f"baseline {baseline.name!r} is {baseline.run_status.value}; it cannot be used"
            )
        findings = verify_run(self._db, baseline_run_id)
        if findings:
            details = "; ".join(f"{f.location}: {f.detail}" for f in findings)
            raise IntegrityViolationError(f"baseline failed its integrity check: {details}")
        return baseline, FileRecordRepository(self._db, self._audit).list_for_run(baseline_run_id)

    def baseline_scan_options(self, baseline_run_id: str) -> ScanOptions:
        """The scan options a baseline was made with, so that a new scan is comparable."""
        stored_run = RunRepository(self._db, self._audit).get(baseline_run_id)
        if stored_run is None:
            raise IntegrityViolationError(f"run {baseline_run_id} does not exist")
        bp = stored_run.parameters
        return ScanOptions(
            algorithms=tuple(HashAlgorithm(a) for a in bp["algorithms"]),
            symlink_policy=SymlinkPolicy(bp["symlink_policy"]),
            exclude_patterns=tuple(bp["exclude_patterns"]),
            mime_detector=detect_mime,
        )

    def _analyzer_for(self, baseline_run_id: str) -> IntegrityAnalyzer:
        return IntegrityAnalyzer(
            self._adapter, self.baseline_scan_options(baseline_run_id), self._compare_options
        )

    def _compare_parameters(
        self, baseline: BaselineRow, analyzer: IntegrityAnalyzer
    ) -> dict[str, Any]:
        return {
            "baseline_run_id": baseline.run_id,
            "baseline_name": baseline.name,
            "baseline_manifest_digest": baseline.manifest_digest,
            **_scan_parameters(analyzer.scan_options, self._compare_options),
        }

    def check_baseline(
        self,
        baseline_run_id: str,
        record_if: Callable[[ComparisonResult], bool],
        *,
        parameters: Mapping[str, Any] | None = None,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> CheckOutcome:
        """Rescan the baseline's own location; store a run only if ``record_if`` says so.

        For checks that repeat all day: an uneventful one leaves no run behind, so
        the database does not grow by a full file list every few minutes.
        """
        baseline, baseline_records = self.load_baseline(baseline_run_id)
        analyzer = self._analyzer_for(baseline_run_id)
        started = utc_now_iso()
        current = list(analyzer.scan(baseline.root_path, cancel=cancel, progress=progress))
        comparison = analyzer.compare(baseline_records, current)
        if not record_if(comparison):
            return CheckOutcome(comparison, None)
        params = {
            **self._compare_parameters(baseline, analyzer),
            "scan_started_at": started,
            **(parameters or {}),
        }

        def work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            FileRecordRepository(self._db, self._audit).add_many(run_id, current)
            return self._store_comparison(run_id, baseline_run_id, analyzer, comparison, current)

        outcome = execute_run(
            self._db, RunType.INTEGRITY_COMPARE, baseline.root_path, analyzer.algorithms, params,
            work,
        )  # fmt: skip
        return CheckOutcome(comparison, outcome)

    def _store_comparison(
        self,
        run_id: str,
        baseline_run_id: str,
        analyzer: IntegrityAnalyzer,
        comparison: ComparisonResult,
        current: list[FileRecord],
    ) -> WorkResult:
        ChangeItemRepository(self._db).add_many(run_id, baseline_run_id, comparison.items)
        summary: dict[str, Any] = {
            "scan": _summary_dict(analyzer.summary),
            "changes": {t.value: n for t, n in comparison.counts.items()},
            "manifest_digest": manifest_digest(current),
        }
        had_errors = analyzer.summary.errors > 0 or comparison.counts[ChangeType.ERROR] > 0
        return WorkResult(summary, had_errors)

    def compare_with_baseline(
        self,
        baseline_run_id: str,
        root: str | os.PathLike[str] | None = None,
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
        session: AnalysisSession | None = None,
    ) -> CompareOutcome:
        """Rescan (``root`` or the baseline's own root) and classify every change.

        The baseline is integrity-checked first. The new scan reuses the
        baseline's hash algorithms, symlink policy and exclusions so that the
        two snapshots are comparable.
        """
        baseline, baseline_records = self.load_baseline(baseline_run_id)
        analyzer = self._analyzer_for(baseline_run_id)
        root_path = os.path.abspath(os.fspath(root)) if root else baseline.root_path
        params = self._compare_parameters(baseline, analyzer)
        results: list[ComparisonResult] = []

        def work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            current: list[FileRecord] = []

            def stream() -> Any:
                for rec in analyzer.scan(root_path, cancel=cancel, progress=progress):
                    current.append(rec)
                    partial.update(_summary_dict(analyzer.summary))
                    yield rec

            FileRecordRepository(self._db, self._audit).add_many(run_id, stream())
            comparison = analyzer.compare(baseline_records, current)
            result = self._store_comparison(run_id, baseline_run_id, analyzer, comparison, current)
            results.append(comparison)
            return result

        outcome = execute_run(
            self._db, RunType.INTEGRITY_COMPARE, root_path, analyzer.algorithms, params, work,
            session=session,
        )  # fmt: skip
        comparison = results[0] if results else None
        return CompareOutcome(
            outcome, baseline_run_id, comparison, dict(comparison.counts) if comparison else {}
        )
