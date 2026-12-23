"""Digital signature workflow (module D) with persistence and sealing."""

from __future__ import annotations

import contextlib
import os
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from asgard.core.enums import EntryType, RunType
from asgard.core.errors import FileAccessError, UnsupportedOnPlatformError
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.session import AnalysisSession
from asgard.core.walker import ScanOptions, TreeScanner
from asgard.modules.metadata import detect_mime
from asgard.modules.signature import SignatureChecker, SignatureResult, availability
from asgard.modules.signature.revocation import Fetcher, RevocationChecker, fetch_http
from asgard.modules.version_compare import PEInfo, analyze_pe, looks_like_pe
from asgard.platform import get_platform_adapter
from asgard.services.runner import RunOutcome, WorkResult, execute_run
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import FileRecordRepository, PeInfoRepository, SignatureRepository


def signatures_available() -> tuple[bool, str]:
    """Whether signature checking works on this machine, with the reason if not."""
    return availability()


def signature_checker(
    adapter: PlatformAdapter | None = None, trusted_roots: Iterable[bytes] = ()
) -> Callable[[str], Mapping[str, Any]] | None:
    """A ``path -> signature row`` callable for other workflows, or ``None`` if unavailable."""
    ok, _reason = availability()
    if not ok:
        return None
    checker = SignatureChecker(adapter or get_platform_adapter(), trusted_roots)
    return lambda path: checker.check(path).as_row()


def revocation_counts(results: Iterable[SignatureResult]) -> dict[str, int]:
    """Number of files per revocation status."""
    return dict(sorted(Counter(r.revocation.value for r in results).items()))


@dataclass(frozen=True, slots=True)
class SignatureItem:
    """Result for one PE file."""

    rel_path: str
    result: SignatureResult
    pe: PEInfo | None


@dataclass(frozen=True, slots=True)
class SignatureOutcome:
    """Run information plus one item per PE file found."""

    run: RunOutcome
    items: list[SignatureItem]


class SignatureService:
    """Check Authenticode signatures of the PE files in a file or folder."""

    def __init__(
        self,
        db: Database,
        adapter: PlatformAdapter | None = None,
        scan_options: ScanOptions | None = None,
        trusted_roots: Iterable[bytes] = (),
        check_revocation: bool = False,
        fetch: Fetcher = fetch_http,
    ) -> None:
        """``check_revocation`` asks the certificate authorities online (``fetch``)."""
        roots = tuple(trusted_roots)
        self._db = db
        self._adapter = adapter or get_platform_adapter()
        base = scan_options or ScanOptions()
        self._options = ScanOptions(
            base.algorithms, base.symlink_policy, base.exclude_patterns, True, detect_mime
        ).normalised()
        revocation = RevocationChecker(fetch) if check_revocation else None
        self._checker = SignatureChecker(self._adapter, roots, revocation=revocation)
        self._custom_roots = bool(roots)
        self._check_revocation = check_revocation

    def analyze(
        self,
        path: str | os.PathLike[str],
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
        session: AnalysisSession | None = None,
    ) -> SignatureOutcome:
        """Scan ``path``, check every PE file and store a SIGNATURE run.

        Raises :class:`UnsupportedOnPlatformError` before any run is created
        when signature checking cannot run on this machine.
        """
        ok, reason = availability()
        if not ok:
            raise UnsupportedOnPlatformError(reason)
        target = os.path.abspath(os.fspath(path))
        if not os.path.exists(target):
            raise ValueError(f"{target} does not exist")
        params = {
            "algorithms": [a.value for a in self._options.algorithms],
            "symlink_policy": self._options.symlink_policy.value,
            "exclude_patterns": list(self._options.exclude_patterns),
            "method": "Asgard Authenticode verifier (embedded signatures only)",
            "trust_anchors": "custom" if self._custom_roots else "mscerts (Microsoft roots)",
            "revocation_checked": self._check_revocation,
        }
        items: list[SignatureItem] = []

        def work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            scanner = TreeScanner(self._adapter, self._options, cancel=cancel, progress=progress)
            records = list(scanner.scan(target))
            is_dir = os.path.isdir(target)
            pe_infos: dict[str, PEInfo] = {}
            results: dict[str, SignatureResult] = {}
            for rec in records:
                if rec.entry_type is not EntryType.FILE or not rec.is_ok:
                    continue
                if not looks_like_pe(rec.rel_path, rec.mime_type):
                    continue
                if cancel is not None:
                    cancel.raise_if_cancelled()
                full = os.path.join(target, *rec.fs_rel_path.split("/")) if is_dir else target
                result = self._checker.check(full)
                if result.status.value == "not_pe":
                    continue
                results[rec.rel_path] = result
                with contextlib.suppress(FileAccessError):
                    pe_infos[rec.rel_path] = analyze_pe(self._adapter, full)
                items.append(SignatureItem(rec.rel_path, result, pe_infos.get(rec.rel_path)))
                partial["checked"] = len(items)
            FileRecordRepository(self._db, AuditLog(self._db)).add_many(run_id, records)
            PeInfoRepository(self._db).add_many(
                run_id, {p: i.as_dict() for p, i in pe_infos.items()}
            )
            SignatureRepository(self._db).add_many(
                run_id, {p: r.as_row() for p, r in results.items()}
            )
            counts: dict[str, int] = {}
            for r in results.values():
                counts[r.status.value] = counts.get(r.status.value, 0) + 1
            summary: dict[str, Any] = {
                "entries": len(records),
                "pe_files": len(results),
                "statuses": counts,
                "read_errors": scanner.summary.errors,
            }
            if self._check_revocation:
                summary["revocation"] = revocation_counts(results.values())
            had_errors = scanner.summary.errors > 0 or counts.get("error", 0) > 0
            return WorkResult(summary, had_errors)

        outcome = execute_run(
            self._db, RunType.SIGNATURE, target, self._options.algorithms, params, work,
            session=session,
        )  # fmt: skip
        return SignatureOutcome(outcome, items)
