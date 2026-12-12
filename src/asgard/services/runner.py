"""Shared run lifecycle: create -> work -> finish -> seal, whatever happens.

A run is always finished and sealed, also when it is cancelled or fails, so
partial results stay on record and cannot be edited afterwards. The status
tells the truth: CANCELLED and FAILED runs are never shown as completed.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from asgard.core.enums import HashAlgorithm, RunStatus, RunType
from asgard.core.errors import AsgardError, OperationCancelledError, RunFailedError
from asgard.core.session import AnalysisSession
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import RunRepository


@dataclass(frozen=True, slots=True)
class RunOutcome:
    """What happened to a run."""

    run_id: str
    status: RunStatus
    summary: dict[str, Any]
    result_digest: str


class WorkResult:
    """Returned by the work function: summary and whether entry errors occurred."""

    def __init__(self, summary: Mapping[str, Any], had_errors: bool) -> None:
        self.summary = dict(summary)
        self.had_errors = had_errors


def execute_run(
    db: Database,
    run_type: RunType,
    target: str,
    algorithms: Iterable[HashAlgorithm],
    parameters: Mapping[str, Any],
    work: Callable[[str, dict[str, Any]], WorkResult],
    *,
    session: AnalysisSession | None = None,
) -> RunOutcome:
    """Run ``work(run_id, partial_summary)`` inside a recorded, sealed analysis run.

    ``work`` may fill ``partial_summary`` as it goes so a cancelled or failed
    run still records how far it got. A failure is raised as
    :class:`RunFailedError` (carrying the run id) after the run has been
    finished as FAILED and sealed; non-``Exception`` interrupts propagate as is.
    """
    audit = AuditLog(db)
    runs = RunRepository(db, audit)
    run_id = runs.create(session or AnalysisSession(), run_type, target, algorithms, parameters)
    partial: dict[str, Any] = {}
    failure: BaseException | None = None
    message = ""
    try:
        result = work(run_id, partial)
        status = RunStatus.COMPLETED_WITH_ERRORS if result.had_errors else RunStatus.COMPLETED
        summary = result.summary
    except OperationCancelledError:
        status, summary = RunStatus.CANCELLED, {**partial, "cancelled": True}
    except (AsgardError, OSError) as exc:
        status = RunStatus.FAILED
        message = f"{type(exc).__name__}: {exc}"
        summary = {**partial, "error": message}
        failure = exc
    except BaseException as exc:  # unexpected bug: still close the run, then propagate
        status = RunStatus.FAILED
        summary = {**partial, "error": f"internal error: {type(exc).__name__}: {exc}"}
        failure = exc
    runs.finish(run_id, status, summary)
    digest = runs.seal(run_id)
    if isinstance(failure, Exception):
        raise RunFailedError(run_id, message or repr(failure)) from failure
    if failure is not None:
        raise failure
    return RunOutcome(run_id, status, summary, digest)
