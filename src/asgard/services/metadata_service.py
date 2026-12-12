"""Metadata analysis workflow (module E) with persistence and sealing."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from asgard.core.enums import ReadStatus, RunType
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.session import AnalysisSession
from asgard.core.walker import ScanOptions
from asgard.modules.metadata import MetadataAnalyzer, MetadataReport
from asgard.platform import get_platform_adapter
from asgard.services.runner import RunOutcome, WorkResult, execute_run
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import FileRecordRepository


@dataclass(frozen=True, slots=True)
class MetadataOutcome:
    """Run information plus one report per analysed entry."""

    run: RunOutcome
    reports: list[MetadataReport]


class MetadataService:
    """Analyse metadata of a file or tree and keep the result as a sealed run."""

    def __init__(
        self,
        db: Database,
        adapter: PlatformAdapter | None = None,
        options: ScanOptions | None = None,
    ) -> None:
        self._db = db
        self._analyzer = MetadataAnalyzer(adapter or get_platform_adapter(), options)

    def analyze(
        self,
        path: str | os.PathLike[str],
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
        session: AnalysisSession | None = None,
    ) -> MetadataOutcome:
        """Analyse ``path`` and store records in a METADATA run."""
        target = os.path.abspath(os.fspath(path))
        opts = self._analyzer.options
        params = {
            "algorithms": [a.value for a in opts.algorithms],
            "symlink_policy": opts.symlink_policy.value,
            "exclude_patterns": list(opts.exclude_patterns),
        }
        reports: list[MetadataReport] = []

        def work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            records, found = self._analyzer.analyze(target, cancel=cancel, progress=progress)
            reports.extend(found)
            FileRecordRepository(self._db, AuditLog(self._db)).add_many(run_id, records)
            errors = sum(1 for r in records if r.read_status is ReadStatus.ERROR)
            return WorkResult({"entries": len(records), "errors": errors}, errors > 0)

        outcome = execute_run(
            self._db, RunType.METADATA, target, opts.algorithms, params, work, session=session
        )
        return MetadataOutcome(outcome, reports)
