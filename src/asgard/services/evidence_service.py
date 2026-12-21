"""Evidence workflows (module C) with persistence, audit timeline and sealing."""

from __future__ import annotations

import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Any

from asgard.core.enums import AccessMode, HashAlgorithm, IntegrityStatus, RunType
from asgard.core.errors import IntegrityViolationError
from asgard.core.hashing import DEFAULT_ALGORITHMS, normalise_algorithms
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.session import AnalysisSession
from asgard.core.text import restore_bytes
from asgard.modules.evidence import (
    EvidenceAnalyzer,
    EvidenceResult,
    HashObservation,
    collect_evidence_files,
    judge,
)
from asgard.platform import get_platform_adapter
from asgard.services.runner import RunOutcome, WorkResult, execute_run
from asgard.storage.audit import AuditEvent, AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import EvidenceRepository, RunRepository
from asgard.storage.verify import verify_run


@dataclass(frozen=True, slots=True)
class EvidenceItemOutcome:
    """Result for one evidence file as shown to the user."""

    source_path: str
    status: IntegrityStatus
    reason: str
    pre: HashObservation
    post: HashObservation | None
    copy: HashObservation | None = None


@dataclass(frozen=True, slots=True)
class EvidenceOutcome:
    """Run information plus one item per evidence file."""

    run: RunOutcome
    items: list[EvidenceItemOutcome]
    skipped: list[tuple[str, str]]


def _counts(items: Sequence[EvidenceItemOutcome]) -> dict[str, int]:
    return {s.value: sum(1 for i in items if i.status is s) for s in IntegrityStatus}


def _inside(path: str, folder: str) -> bool:
    # realpath: a link or junction that points into the evidence counts as inside.
    path = os.path.normcase(os.path.realpath(path))
    folder = os.path.normcase(os.path.realpath(folder))
    try:
        return os.path.commonpath([path, folder]) == folder
    except ValueError:  # different drives on Windows
        return False


def _on_disk(path: str) -> str:
    """The stored path, or its unescaped form for a name that was not valid Unicode."""
    if os.path.lexists(path) or "\\x" not in path:
        return path
    restored = restore_bytes(path)
    return restored if os.path.lexists(restored) else path


class EvidenceService:
    """Acquire evidence (pre/post hashes, optional verified copy) and re-verify it later."""

    def __init__(
        self,
        db: Database,
        adapter: PlatformAdapter | None = None,
        algorithms: Iterable[HashAlgorithm] = DEFAULT_ALGORITHMS,
    ) -> None:
        self._db = db
        self._adapter = adapter or get_platform_adapter()
        self._algorithms = normalise_algorithms(algorithms)

    def acquire(
        self,
        sources: Iterable[str | os.PathLike[str]],
        *,
        case_label: str | None = None,
        mode: AccessMode = AccessMode.IN_PLACE,
        copy_dir: str | os.PathLike[str] | None = None,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
        session: AnalysisSession | None = None,
    ) -> EvidenceOutcome:
        """Hash every evidence file before and after handling and store an EVIDENCE run.

        Raises :class:`ValueError` before any run is created when nothing can be
        analysed or the copy folder is unsafe (missing, or inside the evidence).
        """
        roots = [os.path.abspath(os.fspath(s)) for s in sources]
        files, skipped = collect_evidence_files(roots)
        if not files:
            raise ValueError("no regular evidence files were found in the selection")
        copy_root: str | None = None
        if mode is AccessMode.VERIFIED_COPY:
            if copy_dir is None:
                raise ValueError("a destination folder is required for a verified copy")
            copy_root = os.path.abspath(os.fspath(copy_dir))
            if any(_inside(copy_root, r) for r in roots if os.path.isdir(r)):
                raise ValueError("the copy folder must not be inside the evidence folder")
        session = session or AnalysisSession()
        label = (case_label or "").strip() or None
        params: dict[str, Any] = {
            "case_label": label,
            "access_mode": mode.value,
            "copy_dir": copy_root,
            "sources": roots,
            "skipped": [{"path": p, "reason": r} for p, r in skipped],
        }
        target = roots[0] if len(roots) == 1 else os.path.commonpath(roots)
        items: list[EvidenceItemOutcome] = []
        analyzer = EvidenceAnalyzer(
            self._adapter, self._algorithms, cancel=cancel, progress=progress
        )
        run_copy_dir = None if copy_root is None else os.path.join(copy_root, session.run_id)

        def work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            audit = AuditLog(self._db)
            with self._db.transaction() as tx:
                for path, reason in skipped:
                    audit.append(
                        AuditEvent.FILE_ERROR,
                        {"path": path, "error_code": reason, "error_message": "not analysed"},
                        run_id=run_id, conn=tx,
                    )  # fmt: skip
            for path in files:
                result = analyzer.examine(path, mode, run_copy_dir, total=len(files))
                self._store(run_id, label, result)
                items.append(
                    EvidenceItemOutcome(
                        path, result.status, result.reason, result.pre, result.post, result.copy
                    )
                )
                partial.update(self._summary(items, skipped))
            summary = self._summary(items, skipped)
            return WorkResult(summary, summary["incomplete"] > 0 or bool(skipped))

        outcome = execute_run(
            self._db, RunType.EVIDENCE, target, self._algorithms, params, work, session=session
        )
        return EvidenceOutcome(outcome, items, skipped)

    def reverify(
        self,
        run_id: str,
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
        session: AnalysisSession | None = None,
    ) -> EvidenceOutcome:
        """Hash the sources of an earlier EVIDENCE run again and compare with its pre hashes.

        The earlier run is integrity-checked first; a tampered or unsealed run
        raises :class:`IntegrityViolationError` and nothing is recorded.
        """
        run = RunRepository(self._db, AuditLog(self._db)).get(run_id)
        if run is None or run.run_type is not RunType.EVIDENCE:
            raise ValueError(f"{run_id} is not an evidence run")
        findings = verify_run(self._db, run_id)
        if findings:
            raise IntegrityViolationError(
                "evidence run failed its integrity check: "
                + "; ".join(f"{f.location}: {f.detail}" for f in findings)
            )
        recorded = EvidenceRepository(self._db).list_for_run(run_id)
        if not recorded:
            raise ValueError("the evidence run holds no evidence items")
        params = {"reverifies_run_id": run_id, "case_label": recorded[0].case_label}
        algorithms = sorted({a for r in recorded for a in r.pre_hashes} or set(self._algorithms))
        analyzer = EvidenceAnalyzer(self._adapter, algorithms, cancel=cancel, progress=progress)
        items: list[EvidenceItemOutcome] = []

        def work(new_run_id: str, partial: dict[str, Any]) -> WorkResult:
            for row in recorded:
                reference = HashObservation(row.source_path, row.pre_at or "", row.pre_hashes)
                if not row.pre_hashes:
                    reference = HashObservation(
                        row.source_path, row.pre_at or "", {},
                        error_code="NO_RECORDED_HASH",
                        error_message="the original run has no pre hash for this file",
                    )  # fmt: skip
                obs = analyzer.observe(_on_disk(row.source_path), total=len(recorded), count=True)
                obs = replace(obs, path=row.source_path)  # report the name as recorded
                status, reason = judge(reference, obs)
                result = EvidenceResult(
                    row.source_path, row.access_mode, reference, obs, None, status, reason
                )
                self._store(new_run_id, row.case_label, result, reverify=True)
                items.append(EvidenceItemOutcome(row.source_path, status, reason, reference, obs))
                partial.update(self._summary(items, []))
            summary = {**self._summary(items, []), "reverifies_run_id": run_id}
            return WorkResult(summary, summary["incomplete"] > 0)

        outcome = execute_run(
            self._db, RunType.EVIDENCE, run.target_path, algorithms, params, work,
            session=session,
        )  # fmt: skip
        return EvidenceOutcome(outcome, items, [])

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _summary(
        items: Sequence[EvidenceItemOutcome], skipped: Sequence[tuple[str, str]]
    ) -> dict[str, Any]:
        return {"items": len(items), **_counts(items), "skipped": len(skipped)}

    def _store(
        self, run_id: str, label: str | None, result: EvidenceResult, *, reverify: bool = False
    ) -> None:
        """Write the timeline events and the evidence row in one transaction."""
        audit = AuditLog(self._db)
        post = result.post
        with self._db.transaction() as tx:
            if not reverify:
                audit.append(
                    AuditEvent.EVIDENCE_HASHED, {"stage": "pre", **result.pre.as_dict()},
                    run_id=run_id, conn=tx,
                )  # fmt: skip
            if result.copy is not None:
                audit.append(
                    AuditEvent.EVIDENCE_COPIED,
                    {"source": result.source_path, **result.copy.as_dict()},
                    run_id=run_id, conn=tx,
                )  # fmt: skip
            if post is not None:
                audit.append(
                    AuditEvent.EVIDENCE_HASHED,
                    {"stage": "reverify" if reverify else "post", **post.as_dict()},
                    run_id=run_id, conn=tx,
                )  # fmt: skip
            audit.append(
                AuditEvent.EVIDENCE_RESULT,
                {"source": result.source_path, "status": result.status.value,
                 "reason": result.reason, "copy_path": result.copy_path},
                run_id=run_id, conn=tx,
            )  # fmt: skip
            EvidenceRepository(self._db).add(
                run_id,
                case_label=label,
                source_path=result.source_path,
                access_mode=result.access_mode,
                pre_hashes=result.pre.hashes,
                post_hashes={} if post is None else post.hashes,
                pre_at=result.pre.at or None,
                post_at=None if post is None else post.at,
                status=result.status,
                conn=tx,
            )
