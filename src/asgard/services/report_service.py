"""Build reports from stored runs, export them and keep their hashes on record.

A report is generated only for a finished, sealed run that still passes its
integrity check. Every exported file is hashed (SHA-256); the hash is stored in
``reports`` and in a ``REPORT_EXPORTED`` audit entry, so a report file edited
later is detected by :meth:`ReportService.verify_file`.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from asgard import __version__
from asgard.core.enums import ChangeType, HashAlgorithm, ReportFormat, RunType
from asgard.core.errors import IntegrityViolationError
from asgard.core.models import FileRecord
from asgard.core.session import current_actor
from asgard.core.timeutil import ns_to_iso, utc_now_iso
from asgard.reporting import Report, Table, platform_notes, write_csv, write_json, write_pdf
from asgard.storage.audit import AuditEntry, AuditEvent, AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import (
    ChangeItemRepository,
    EvidenceRepository,
    FileRecordRepository,
    ReportRepository,
    ReportRow,
    RunRepository,
    RunRow,
)
from asgard.storage.verify import verify_run

RUN_TITLES = {
    RunType.BASELINE: "Baseline",
    RunType.INTEGRITY_COMPARE: "File Integrity Comparison",
    RunType.VERSION_COMPARE: "Software Version Comparison",
    RunType.EVIDENCE: "Evidence Integrity",
    RunType.METADATA: "Metadata Analysis",
    RunType.SIGNATURE: "Digital Signature",
    RunType.YARA: "YARA Scan",
}

_WRITERS: dict[ReportFormat, Callable[[Report, str], Any]] = {
    ReportFormat.PDF: write_pdf,
    ReportFormat.JSON: write_json,
    ReportFormat.CSV: write_csv,
}

_CHANGE_ORDER = {c: i for i, c in enumerate(
    [ChangeType.ERROR, ChangeType.DELETED, ChangeType.MODIFIED, ChangeType.ADDED,
     ChangeType.METADATA_CHANGED, ChangeType.UNCHANGED]
)}  # fmt: skip


@dataclass(frozen=True, slots=True)
class ExportedReport:
    """One written report file."""

    report_id: int
    format: ReportFormat
    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class ReportCheck:
    """Result of re-hashing an exported report file."""

    report: ReportRow
    ok: bool
    actual_sha256: str | None
    reason: str


def file_sha256(path: str) -> str:
    """SHA-256 of a file, read in 1 MiB chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def describe_event(entry: AuditEntry) -> str:
    """One-line, human-readable summary of an audit entry for the timeline."""
    p = entry.payload
    match entry.event_type:
        case AuditEvent.RUN_STARTED:
            return f"{p.get('run_type')} started on {p.get('target_path')}"
        case AuditEvent.RUN_FINISHED:
            return f"finished: {p.get('status')}"
        case AuditEvent.RUN_SEALED:
            return f"sealed, {p.get('rows')} result rows, digest {p.get('result_digest')}"
        case AuditEvent.FILE_ERROR:
            where = p.get("rel_path") or p.get("path")
            return f"{where}: {p.get('error_code')} {p.get('error_message') or ''}".strip()
        case AuditEvent.EVIDENCE_HASHED | AuditEvent.EVIDENCE_COPIED:
            stage = p.get("stage") or "copy"
            if p.get("error_code"):
                return f"{stage}: {p.get('path')} failed ({p.get('error_code')})"
            sha = (p.get("hashes") or {}).get("sha256") or (p.get("hashes") or {}).get("sha512")
            return f"{stage}: {p.get('path')} at {p.get('at')} hash {sha}"
        case AuditEvent.EVIDENCE_RESULT:
            return f"{p.get('source')}: {p.get('status')} ({p.get('reason')})"
        case AuditEvent.REPORT_EXPORTED:
            return f"{p.get('format')} report {p.get('file_path')} sha256 {p.get('file_sha256')}"
    return ", ".join(f"{k}={v}" for k, v in sorted(p.items()))


def _file_row(rec: FileRecord) -> dict[str, Any]:
    m = rec.metadata
    return {
        "path": rec.rel_path,
        "type": rec.entry_type.value,
        "status": rec.read_status.value,
        "size": None if m is None else m.size,
        "mime": rec.mime_type,
        "modified": None if m is None else ns_to_iso(m.mtime_ns),
        "owner": None if m is None else m.owner,
        "permissions": None if m is None or m.mode is None else oct(m.mode & 0o7777),
        "sha256": rec.hashes.get(HashAlgorithm.SHA256),
        "sha512": rec.hashes.get(HashAlgorithm.SHA512),
        "error": f"{rec.error_code}: {rec.error_message}" if rec.error_code else None,
    }


class ReportService:
    """Report generation, export history and verification of exported files."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._audit = AuditLog(db)

    # ------------------------------------------------------------------ build

    def build(self, run_id: str, *, generated_by: str | None = None) -> Report:
        """Assemble the report of a sealed run that passes its integrity check."""
        run = RunRepository(self._db, self._audit).get(run_id)
        if run is None:
            raise ValueError(f"run {run_id} does not exist")
        if not run.sealed:
            raise ValueError("only finished and sealed runs can be reported")
        findings = verify_run(self._db, run_id)
        if findings:
            raise IntegrityViolationError(
                "the run failed its integrity check, no report was generated: "
                + "; ".join(f"{f.location}: {f.detail}" for f in findings)
            )
        table, extra = self._findings(run)
        entries = self._audit.entries(run_id)
        head = self._audit.head()
        return Report(
            title=f"Asgard {RUN_TITLES.get(run.run_type, run.run_type.value)} Report",
            generated_at=utc_now_iso(),
            generated_by=generated_by or current_actor(),
            app_version=__version__,
            run={
                "run_id": run.id,
                "run_type": run.run_type.value,
                "status": run.status.value,
                "target_path": run.target_path,
                "hash_algorithms": ", ".join(a.value for a in run.hash_algorithms),
                "actor": run.actor,
                "started_at": run.started_at,
                "finished_at": run.finished_at,
                "sealed_at": run.sealed_at,
                "result_digest": run.result_digest,
            },
            environment=run.environment,
            parameters=run.parameters,
            summary=run.summary or {},
            findings=table,
            extra_tables=extra,
            timeline=Table(
                "Audit timeline",
                [
                    ("seq", "Seq"),
                    ("ts_utc", "Time (UTC)"),
                    ("event", "Event"),
                    ("detail", "Detail"),
                    ("entry_hash", "Entry hash"),
                ],
                [
                    {
                        "seq": e.seq,
                        "ts_utc": e.ts_utc,
                        "event": e.event_type,
                        "detail": describe_event(e),
                        "entry_hash": e.entry_hash,
                    }
                    for e in entries
                ],
                mono=frozenset({"entry_hash"}),
                wide=frozenset({"detail", "entry_hash"}),
            ),
            chain_head={"seq": head.seq, "entry_hash": head.entry_hash},
            notes=platform_notes(str(run.environment.get("os_name", ""))),
        )

    def _findings(self, run: RunRow) -> tuple[Table, list[Table]]:
        if run.run_type is RunType.EVIDENCE:
            return self._evidence_table(run), []
        if run.run_type is RunType.INTEGRITY_COMPARE:
            return self._changes_table(run), []
        records = FileRecordRepository(self._db, self._audit).list_for_run(run.id)
        columns = [("path", "Path"), ("type", "Type"), ("status", "Status"), ("size", "Size"),
                   ("mime", "MIME"), ("modified", "Modified (UTC)"), ("owner", "Owner"),
                   ("permissions", "Permissions"), ("sha256", "SHA-256"),
                   ("sha512", "SHA-512"), ("error", "Error")]  # fmt: skip
        return Table("Files", columns, [_file_row(r) for r in records],
                     mono=frozenset({"path", "sha256", "sha512"}),
                     wide=frozenset({"path", "sha256", "sha512"})), []  # fmt: skip

    def _changes_table(self, run: RunRow) -> Table:
        baseline_id = str(run.parameters.get("baseline_run_id", ""))
        files = FileRecordRepository(self._db, self._audit)
        old = {r.rel_path: r for r in files.list_for_run(baseline_id)} if baseline_id else {}
        new = {r.rel_path: r for r in files.list_for_run(run.id)}
        items = sorted(
            ChangeItemRepository(self._db).list_for_run(run.id),
            key=lambda c: (_CHANGE_ORDER.get(c.change_type, 9), c.rel_path),
        )
        rows = []
        for item in items:
            changes = item.details.get("changes", [])
            o, n = old.get(item.rel_path), new.get(item.rel_path)
            rows.append({
                "path": item.rel_path,
                "result": item.change_type.value,
                "changed": ", ".join(str(c["field"]) for c in changes) or None,
                "old_sha256": None if o is None else o.hashes.get(HashAlgorithm.SHA256),
                "new_sha256": None if n is None else n.hashes.get(HashAlgorithm.SHA256),
                "detail": item.details.get("reason")
                or "; ".join(f"{c['field']}: {c['old']} -> {c['new']}" for c in changes
                             if not str(c["field"]).startswith("content_")) or None,
            })  # fmt: skip
        return Table(
            "Changes",
            [("path", "Path"), ("result", "Result"), ("changed", "Changed fields"),
             ("old_sha256", "SHA-256 before"), ("new_sha256", "SHA-256 after"),
             ("detail", "Detail")],
            rows,
            note="Ordered by severity: errors, deleted, modified, added, metadata, unchanged.",
            mono=frozenset({"path", "old_sha256", "new_sha256"}),
            wide=frozenset({"path", "old_sha256", "new_sha256", "detail"}),
        )  # fmt: skip

    def _evidence_table(self, run: RunRow) -> Table:
        copies = {
            e.payload.get("source"): e.payload.get("copy_path")
            for e in self._audit.entries(run.id)
            if e.event_type == AuditEvent.EVIDENCE_RESULT
        }
        rows = [
            {"source": r.source_path, "access_mode": r.access_mode.value,
             "status": r.integrity_status.value,
             "pre_sha256": r.pre_hashes.get(HashAlgorithm.SHA256),
             "post_sha256": r.post_hashes.get(HashAlgorithm.SHA256),
             "pre_sha512": r.pre_hashes.get(HashAlgorithm.SHA512),
             "post_sha512": r.post_hashes.get(HashAlgorithm.SHA512),
             "pre_at": r.pre_at, "post_at": r.post_at, "working_copy": copies.get(r.source_path)}
            for r in EvidenceRepository(self._db).list_for_run(run.id)
        ]  # fmt: skip
        reverified = run.parameters.get("reverifies_run_id")
        note = (
            f"Re-verification of run {reverified}: 'before' is the hash recorded then."
            if reverified else None
        )  # fmt: skip
        return Table(
            "Evidence items",
            [("source", "Source"), ("access_mode", "Access"), ("status", "Status"),
             ("pre_sha256", "SHA-256 before"), ("post_sha256", "SHA-256 after"),
             ("pre_sha512", "SHA-512 before"), ("post_sha512", "SHA-512 after"),
             ("pre_at", "Before (UTC)"), ("post_at", "After (UTC)"),
             ("working_copy", "Copy")],
            rows,
            note=note,
            mono=frozenset({"source", "pre_sha256", "post_sha256", "pre_sha512",
                            "post_sha512", "working_copy"}),
            wide=frozenset({"source", "pre_sha256", "post_sha256", "pre_sha512",
                            "post_sha512"}),
        )  # fmt: skip

    # ----------------------------------------------------------------- export

    def export(
        self, run_id: str, formats: Iterable[ReportFormat], out_dir: str | os.PathLike[str]
    ) -> list[ExportedReport]:
        """Write the report in each format to ``out_dir`` and record every file.

        Existing files are never overwritten. All files of one call embed the
        same chain head.
        """
        fmts = list(dict.fromkeys(formats))
        if not fmts:
            raise ValueError("choose at least one report format")
        report = self.build(run_id)  # integrity check first: nothing is written on failure
        folder = os.path.abspath(os.fspath(out_dir))
        os.makedirs(folder, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        stem = f"asgard_{report.run['run_type']}_{run_id[:8]}_{stamp}"
        repo = ReportRepository(self._db, self._audit)
        written: list[ExportedReport] = []
        for fmt in fmts:
            final = _free_name(folder, f"{stem}.{fmt.value}")
            partial = final + ".partial"
            try:
                _WRITERS[fmt](report, partial)
                if os.path.lexists(final):  # appeared meanwhile: never overwrite
                    final = _free_name(folder, os.path.basename(final))
                os.replace(partial, final)
            finally:
                if os.path.exists(partial):
                    os.remove(partial)
            digest = file_sha256(final)
            report_id = repo.add(
                run_id, fmt, final, digest, report.generated_at, int(report.chain_head["seq"])
            )
            written.append(ExportedReport(report_id, fmt, final, digest))
        return written

    def list_reports(self, run_id: str | None = None) -> list[ReportRow]:
        """Exported reports, newest first."""
        return ReportRepository(self._db, self._audit).list(run_id)

    def verify_file(self, report_id: int) -> ReportCheck:
        """Re-hash an exported file and compare it with the recorded hash."""
        row = ReportRepository(self._db, self._audit).get(report_id)
        if row is None:
            raise ValueError(f"report {report_id} does not exist")
        try:
            actual = file_sha256(row.file_path)
        except OSError as exc:
            return ReportCheck(row, False, None, f"file cannot be read: {exc.strerror or exc}")
        if actual != row.file_sha256:
            return ReportCheck(row, False, actual, "file content differs from the recorded hash")
        return ReportCheck(row, True, actual, "file matches the recorded hash")


def _free_name(folder: str, name: str) -> str:
    stem, ext = os.path.splitext(name)
    candidate = os.path.join(folder, name)
    n = 2
    while os.path.lexists(candidate):
        candidate = os.path.join(folder, f"{stem}-{n}{ext}")
        n += 1
    return candidate
