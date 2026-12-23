"""Risk assessment (module G): run the checks on a folder and give each file one level.

One scan feeds every check, so all results describe the same moment and end up in
one sealed RISK run: file records, signature results, YARA matches, changes against
the baseline and the level with its reasons.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from asgard.core.diff_engine import CompareOptions, ComparisonResult, compare_snapshots
from asgard.core.enums import ChangeType, EntryType, RiskLevel, RunType
from asgard.core.errors import OptionalDependencyMissingError
from asgard.core.models import FileRecord
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.walker import ScanOptions, TreeScanner
from asgard.modules.metadata import detect_mime
from asgard.modules.risk import RiskAssessment, RiskEvidence, assess, is_program
from asgard.modules.signature import (
    RevocationStatus,
    SignatureChecker,
    SignatureResult,
    SignatureStatus,
)
from asgard.modules.signature import availability as signature_availability
from asgard.modules.signature.revocation import Fetcher, RevocationChecker, fetch_http
from asgard.modules.version_compare import looks_like_pe
from asgard.modules.yara_scan import (
    DEFAULT_TIMEOUT_S,
    MAX_SCAN_BYTES,
    RuleSet,
    YaraScanner,
    YaraScanResult,
)
from asgard.modules.yara_scan import availability as yara_availability
from asgard.platform import get_platform_adapter
from asgard.services.integrity_service import IntegrityService
from asgard.services.runner import RunOutcome, WorkResult, execute_run
from asgard.services.signature_service import revocation_counts
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import (
    ChangeItemRepository,
    FileRecordRepository,
    RiskRepository,
    SignatureRepository,
    YaraRepository,
)


@dataclass(frozen=True, slots=True)
class RiskItem:
    """Level of one file and the results behind it."""

    rel_path: str
    assessment: RiskAssessment
    signature: SignatureResult | None
    yara: YaraScanResult | None
    change: ChangeType | None


@dataclass(frozen=True, slots=True)
class RiskOutcome:
    """Run information, one item per file, and what is missing since the baseline."""

    run: RunOutcome
    items: list[RiskItem]
    deleted: list[str]


class RiskService:
    """Combine signature, YARA and change checks into one level per file."""

    def __init__(
        self,
        db: Database,
        adapter: PlatformAdapter | None = None,
        scan_options: ScanOptions | None = None,
        compare_options: CompareOptions | None = None,
        trusted_roots: Iterable[bytes] = (),
        fetch: Fetcher = fetch_http,
    ) -> None:
        self._db = db
        self._adapter = adapter or get_platform_adapter()
        self._scan_options = scan_options or ScanOptions()
        self._compare_options = compare_options or CompareOptions()
        self._roots = tuple(trusted_roots)
        self._fetch = fetch

    def assess(
        self,
        path: str | os.PathLike[str],
        *,
        rules_path: str | os.PathLike[str] | None = None,
        baseline_run_id: str | None = None,
        check_revocation: bool = False,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
    ) -> RiskOutcome:
        """Assess every regular file under ``path`` and store a RISK run.

        Signatures of programs are always checked; YARA and the comparison only when
        ``rules_path`` / ``baseline_run_id`` are given. A problem with the rules or the
        baseline is raised before any run is created.
        """
        target = os.path.abspath(os.fspath(path))
        if not os.path.exists(target):
            raise ValueError(f"{target} does not exist")
        options, old_records, baseline_params = self._baseline(baseline_run_id)
        rules = self._rules(rules_path)
        signatures_ok, _reason = signature_availability()
        params: dict[str, Any] = {
            "algorithms": [a.value for a in options.algorithms],
            "symlink_policy": options.symlink_policy.value,
            "exclude_patterns": list(options.exclude_patterns),
            "signatures_checked": signatures_ok,
            "revocation_checked": signatures_ok and check_revocation,
            "trust_anchors": "custom" if self._roots else "mscerts (Microsoft roots)",
            **baseline_params,
        }
        if rules is not None and rules_path is not None:
            params |= {
                "rules_path": os.path.abspath(os.fspath(rules_path)),
                "ruleset_sha256": rules.sha256,
                "rule_files": [
                    {"namespace": f.namespace, "sha256": f.sha256} for f in rules.files
                ],
                "rule_count": rules.rule_count,
                "engine": yara_availability()[1],
                "timeout_s": DEFAULT_TIMEOUT_S,
                "max_bytes": MAX_SCAN_BYTES,
            }
        revocation = RevocationChecker(self._fetch) if check_revocation else None
        signature = (
            SignatureChecker(self._adapter, self._roots, revocation=revocation)
            if signatures_ok
            else None
        )
        yara = YaraScanner(self._adapter, rules) if rules is not None else None
        items: list[RiskItem] = []
        deleted: list[str] = []

        def work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            walker = TreeScanner(self._adapter, options, cancel=cancel, progress=progress)
            records = list(walker.scan(target))
            comparison: ComparisonResult | None = None
            if old_records is not None:
                comparison = compare_snapshots(old_records, records, self._compare_options)
                deleted.extend(
                    i.rel_path for i in comparison.items if i.change_type is ChangeType.DELETED
                )
            changes = {i.rel_path: i.change_type for i in comparison.items} if comparison else {}
            is_dir = os.path.isdir(target)
            for rec in records:
                if rec.entry_type is not EntryType.FILE:
                    continue
                if cancel is not None:
                    cancel.raise_if_cancelled()
                full = os.path.join(target, *rec.fs_rel_path.split("/")) if is_dir else target
                items.append(self._item(rec, full, signature, yara, changes.get(rec.rel_path)))
                partial["assessed"] = len(items)
            self._store(run_id, records, items, rules, baseline_run_id, comparison)
            levels = {level.value: 0 for level in RiskLevel}
            for item in items:
                levels[item.assessment.level.value] += 1
            summary: dict[str, Any] = {
                "entries": len(records),
                "files": len(items),
                "levels": levels,
                "read_errors": walker.summary.errors,
            }
            if comparison is not None:
                summary["changes"] = {t.value: n for t, n in comparison.counts.items()}
            if check_revocation:
                found = [i.signature for i in items if i.signature is not None]
                summary["revocation"] = revocation_counts(found)
            problems = [
                {"rel_path": i.rel_path, "problem": i.yara.error or i.yara.skipped}
                for i in items
                if i.yara is not None and not i.yara.scanned
            ]
            if problems:
                summary["problems"] = problems[:200]
            failed = walker.summary.errors > 0 or any(i.yara and i.yara.error for i in items)
            return WorkResult(summary, failed)

        outcome = execute_run(self._db, RunType.RISK, target, options.algorithms, params, work)
        return RiskOutcome(outcome, items, deleted)

    # ------------------------------------------------------------------ inputs

    def _baseline(
        self, run_id: str | None
    ) -> tuple[ScanOptions, list[FileRecord] | None, dict[str, Any]]:
        if run_id is None:
            base = self._scan_options
            options = ScanOptions(
                base.algorithms, base.symlink_policy, base.exclude_patterns, True, detect_mime
            ).normalised()
            return options, None, {}
        service = IntegrityService(self._db, self._adapter)
        baseline, records = service.load_baseline(run_id)
        params = {
            "baseline_run_id": run_id,
            "baseline_name": baseline.name,
            "baseline_manifest_digest": baseline.manifest_digest,
            "compare_metadata_fields": list(self._compare_options.metadata_fields),
            "time_tolerance_ns": self._compare_options.time_tolerance_ns,
        }
        return service.baseline_scan_options(run_id).normalised(), records, params

    @staticmethod
    def _rules(rules_path: str | os.PathLike[str] | None) -> RuleSet | None:
        if rules_path is None:
            return None
        if not yara_availability()[0]:
            raise OptionalDependencyMissingError("yara-python", "YARA scanning")
        return RuleSet.load(rules_path)

    # ---------------------------------------------------------------- one file

    def _item(
        self,
        rec: FileRecord,
        full: str,
        signature: SignatureChecker | None,
        yara: YaraScanner | None,
        change: ChangeType | None,
    ) -> RiskItem:
        if not rec.is_ok:
            reason = f"{rec.error_code}: {rec.error_message or ''}".strip()
            evidence = RiskEvidence(read_error=reason, change=change)
            return RiskItem(rec.rel_path, assess(evidence), None, None, change)
        head = self._head(full)
        signed: SignatureResult | None = None
        if signature is not None and (
            head[:2] == b"MZ" or looks_like_pe(rec.rel_path, rec.mime_type)
        ):
            signed = signature.check(full)
            if signed.status is SignatureStatus.NOT_PE:
                signed = None
        scanned = yara.scan(full) if yara is not None else None
        asked = signed is not None and signed.revocation is not RevocationStatus.NOT_CHECKED
        evidence = RiskEvidence(
            signature=None if signed is None else signed.status.value,
            revocation=signed.revocation.value if signed is not None and asked else None,
            yara_matches=None if scanned is None else [(m.rule, m.meta) for m in scanned.matches],
            yara_problem=None if scanned is None else scanned.error or scanned.skipped,
            change=change,
            is_program=is_program(rec.rel_path, head),
        )
        return RiskItem(rec.rel_path, assess(evidence), signed, scanned, change)

    def _head(self, full: str) -> bytes:
        try:
            with self._adapter.open_readonly(full) as stream:
                return stream.read(4)
        except OSError:  # vanished since the scan; the checks report their own error
            return b""

    # ----------------------------------------------------------------- storage

    def _store(
        self,
        run_id: str,
        records: list[FileRecord],
        items: list[RiskItem],
        rules: RuleSet | None,
        baseline_run_id: str | None,
        comparison: ComparisonResult | None,
    ) -> None:
        FileRecordRepository(self._db, AuditLog(self._db)).add_many(run_id, records)
        SignatureRepository(self._db).add_many(
            run_id, {i.rel_path: i.signature.as_row() for i in items if i.signature is not None}
        )
        if rules is not None:
            matches = {
                i.rel_path: [m.as_row() for m in i.yara.matches]
                for i in items
                if i.yara is not None and i.yara.matches
            }
            YaraRepository(self._db).add_many(run_id, rules.sha256, matches)
        if baseline_run_id is not None and comparison is not None:
            ChangeItemRepository(self._db).add_many(run_id, baseline_run_id, comparison.items)
        RiskRepository(self._db).add_many(
            run_id, {i.rel_path: i.assessment.as_row() for i in items}
        )
