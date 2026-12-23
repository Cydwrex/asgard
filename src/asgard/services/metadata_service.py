"""Metadata analysis workflow (module E) with persistence and sealing."""

from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass, replace
from typing import Any

from asgard.core.enums import EntryType, ReadStatus, RunType
from asgard.core.errors import FileAccessError
from asgard.core.models import FileRecord
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.session import AnalysisSession
from asgard.core.walker import ScanOptions
from asgard.modules.metadata import MetadataAnalyzer, MetadataReport
from asgard.modules.version_compare import PEInfo, analyze_pe, looks_like_pe
from asgard.platform import get_platform_adapter
from asgard.services.runner import RunOutcome, WorkResult, execute_run
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import FileRecordRepository, PeInfoRepository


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
        self._adapter = adapter or get_platform_adapter()
        self._analyzer = MetadataAnalyzer(self._adapter, options)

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
            pe_infos = self._pe_details(target, found, records)
            reports.extend(
                replace(
                    r,
                    version_info=dict(pe_infos[r.rel_path].version_info),
                    notes={k: v for k, v in r.notes.items() if k != "version_info"},
                )
                if r.rel_path in pe_infos else r
                for r in found
            )  # fmt: skip
            FileRecordRepository(self._db, AuditLog(self._db)).add_many(run_id, records)
            PeInfoRepository(self._db).add_many(
                run_id, {p: i.as_dict() for p, i in pe_infos.items()}
            )
            errors = sum(1 for r in records if r.read_status is ReadStatus.ERROR)
            return WorkResult({"entries": len(records), "errors": errors}, errors > 0)

        outcome = execute_run(
            self._db, RunType.METADATA, target, opts.algorithms, params, work, session=session
        )
        return MetadataOutcome(outcome, reports)

    def _pe_details(
        self, target: str, reports: list[MetadataReport], records: list[FileRecord]
    ) -> dict[str, PEInfo]:
        """Parse EXE/DLL files (VERSIONINFO, machine, ...) found in the analysis."""
        fs_names = {r.rel_path: r.fs_rel_path for r in records if r.raw_rel_path}
        found: dict[str, PEInfo] = {}
        is_dir = os.path.isdir(target)
        for r in reports:
            if r.entry_type is not EntryType.FILE or r.read_status is not ReadStatus.OK:
                continue
            if not looks_like_pe(r.rel_path, r.mime_type):
                continue
            full = (
                os.path.join(target, *fs_names.get(r.rel_path, r.rel_path).split("/"))
                if is_dir
                else target
            )
            with contextlib.suppress(FileAccessError):
                found[r.rel_path] = analyze_pe(self._adapter, full)
        return found
