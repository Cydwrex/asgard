"""YARA workflow (module F) with persistence and sealing."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from asgard.core.enums import EntryType, RunType
from asgard.core.errors import OptionalDependencyMissingError
from asgard.core.ports import PlatformAdapter
from asgard.core.progress import CancellationToken, ProgressCallback, no_progress
from asgard.core.session import AnalysisSession
from asgard.core.walker import ScanOptions, TreeScanner
from asgard.modules.yara_scan import (
    DEFAULT_TIMEOUT_S,
    MAX_SCAN_BYTES,
    RuleSet,
    YaraScanner,
    YaraScanResult,
    availability,
    summarize,
)
from asgard.platform import get_platform_adapter
from asgard.services.runner import RunOutcome, WorkResult, execute_run
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import FileRecordRepository, YaraRepository

MAX_LISTED_PROBLEMS = 200


def yara_available() -> tuple[bool, str]:
    """Whether YARA scanning works on this machine, with the reason if not."""
    return availability()


@dataclass(frozen=True, slots=True)
class YaraItem:
    """Result for one scanned file."""

    rel_path: str
    result: YaraScanResult


@dataclass(frozen=True, slots=True)
class YaraOutcome:
    """Run information, the rule set used and one item per regular file."""

    run: RunOutcome
    rules: RuleSet
    items: list[YaraItem]


class YaraService:
    """Scan a file or folder with YARA rules and store a sealed YARA run."""

    def __init__(
        self,
        db: Database,
        adapter: PlatformAdapter | None = None,
        scan_options: ScanOptions | None = None,
        timeout_s: int = DEFAULT_TIMEOUT_S,
        max_bytes: int = MAX_SCAN_BYTES,
    ) -> None:
        self._db = db
        self._adapter = adapter or get_platform_adapter()
        self._options = (scan_options or ScanOptions()).normalised()
        self._timeout = timeout_s
        self._max = max_bytes

    def scan(
        self,
        target_path: str | os.PathLike[str],
        rules_path: str | os.PathLike[str],
        *,
        cancel: CancellationToken | None = None,
        progress: ProgressCallback = no_progress,
        session: AnalysisSession | None = None,
    ) -> YaraOutcome:
        """Compile the rules, scan every regular file and store a YARA run.

        Raises before any run is created: :class:`OptionalDependencyMissingError`
        without yara-python, :class:`~asgard.modules.yara_scan.RuleCompileError` for bad
        rules and :class:`ValueError` for a missing target.
        """
        ok, _reason = availability()
        if not ok:
            raise OptionalDependencyMissingError("yara-python", "YARA scanning")
        target = os.path.abspath(os.fspath(target_path))
        if not os.path.exists(target):
            raise ValueError(f"{target} does not exist")
        rules = RuleSet.load(rules_path)
        params = {
            "algorithms": [a.value for a in self._options.algorithms],
            "symlink_policy": self._options.symlink_policy.value,
            "exclude_patterns": list(self._options.exclude_patterns),
            "rules_path": os.path.abspath(os.fspath(rules_path)),
            "ruleset_sha256": rules.sha256,
            "rule_files": [{"namespace": f.namespace, "sha256": f.sha256} for f in rules.files],
            "rule_count": rules.rule_count,
            "engine": availability()[1],
            "timeout_s": self._timeout,
            "max_bytes": self._max,
        }
        scanner = YaraScanner(self._adapter, rules, self._timeout, self._max)
        items: list[YaraItem] = []

        def work(run_id: str, partial: dict[str, Any]) -> WorkResult:
            walker = TreeScanner(self._adapter, self._options, cancel=cancel, progress=progress)
            records = list(walker.scan(target))
            is_dir = os.path.isdir(target)
            for rec in records:
                if rec.entry_type is not EntryType.FILE or not rec.is_ok:
                    continue
                if cancel is not None:
                    cancel.raise_if_cancelled()
                full = os.path.join(target, *rec.fs_rel_path.split("/")) if is_dir else target
                items.append(YaraItem(rec.rel_path, scanner.scan(full)))
                partial["scanned"] = len(items)
            FileRecordRepository(self._db, AuditLog(self._db)).add_many(run_id, records)
            YaraRepository(self._db).add_many(
                run_id,
                rules.sha256,
                {
                    i.rel_path: [m.as_row() for m in i.result.matches]
                    for i in items
                    if i.result.matches
                },
            )
            problems = [
                {"rel_path": i.rel_path, "problem": i.result.error or i.result.skipped}
                for i in items
                if not i.result.scanned
            ]
            rule_hits: dict[str, int] = {}
            for i in items:
                for m in i.result.matches:
                    key = f"{m.namespace}:{m.rule}"
                    rule_hits[key] = rule_hits.get(key, 0) + 1
            counts = summarize([i.result for i in items])
            summary = {
                "entries": len(records),
                **counts,
                "rule_hits": dict(sorted(rule_hits.items())),
                "problems": problems[:MAX_LISTED_PROBLEMS],
                "read_errors": walker.summary.errors,
            }
            had_errors = walker.summary.errors > 0 or counts["errors"] > 0
            return WorkResult(summary, had_errors)

        outcome = execute_run(
            self._db, RunType.YARA, target, self._options.algorithms, params, work,
            session=session,
        )  # fmt: skip
        return YaraOutcome(outcome, rules, items)
