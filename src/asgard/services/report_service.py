"""Build reports from stored runs, export them and keep their hashes on record.

A report is generated only for a finished, sealed run that still passes its
integrity check. Every exported file is hashed (SHA-256); the hash is stored in
``reports`` and in a ``REPORT_EXPORTED`` audit entry, so a report file edited
later is detected by :meth:`ReportService.verify_file`.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from asgard import __version__
from asgard.core.enums import ChangeType, HashAlgorithm, ReportFormat, RiskLevel, RunType
from asgard.core.errors import IntegrityViolationError
from asgard.core.models import FileRecord
from asgard.core.session import current_actor
from asgard.core.timeutil import ns_to_iso, utc_now_iso
from asgard.modules.risk import factor_text
from asgard.reporting import Report, Table, platform_notes, write_csv, write_json, write_pdf
from asgard.storage.audit import AuditEntry, AuditEvent, AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import (
    ChangeItemRepository,
    EvidenceRepository,
    FileRecordRepository,
    PeInfoRepository,
    ReportRepository,
    ReportRow,
    RiskRepository,
    RunRepository,
    RunRow,
    SignatureRepository,
    SignatureRow,
    VersionComparisonRepository,
    YaraRepository,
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
    RunType.RISK: "Risk Assessment",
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


def signature_table(rows: list[SignatureRow], revocation_checked: bool = False) -> Table:
    """Table of Authenticode results."""
    revocation = (
        "Certificate revocation was asked online (OCSP/CRL); the answer is part of the detail."
        if revocation_checked
        else "Certificate revocation (CRL/OCSP) was not checked."
    )
    return Table(
        "Digital signatures",
        [("path", "Path"), ("status", "Status"), ("signer", "Signer"), ("issuer", "Issuer"),
         ("not_before", "Valid from"), ("not_after", "Valid to"),
         ("countersigned_at", "Timestamp"), ("method", "Method"), ("detail", "Detail")],
        [{"path": r.rel_path, "status": r.status, "signer": r.signer_subject,
          "issuer": r.issuer, "not_before": r.not_before, "not_after": r.not_after,
          "countersigned_at": r.countersigned_at, "method": r.method, "detail": r.detail}
         for r in rows],
        note=f"'not_signed' is an observation, not a verdict about the file. {revocation}",
        mono=frozenset({"path"}), wide=frozenset({"path", "signer", "issuer", "detail"}),
    )  # fmt: skip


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
        if run.run_type is RunType.RISK:
            extra = [self._changes_table(run)] if run.parameters.get("baseline_run_id") else []
            extra += self._pe_tables(run)
            if run.parameters.get("rule_files"):
                extra += self._yara_tables(run)
            return self._risk_table(run), extra
        if run.run_type is RunType.VERSION_COMPARE and run.parameters.get("role") == "comparison":
            return self._changes_table(run), self._version_tables(run)
        records = FileRecordRepository(self._db, self._audit).list_for_run(run.id)
        columns = [("path", "Path"), ("type", "Type"), ("status", "Status"), ("size", "Size"),
                   ("mime", "MIME"), ("modified", "Modified (UTC)"), ("owner", "Owner"),
                   ("permissions", "Permissions"), ("sha256", "SHA-256"),
                   ("sha512", "SHA-512"), ("error", "Error")]  # fmt: skip
        extra = self._pe_tables(run)
        if run.run_type is RunType.YARA:
            extra += self._yara_tables(run)
        return Table("Files", columns, [_file_row(r) for r in records],
                     mono=frozenset({"path", "sha256", "sha512"}),
                     wide=frozenset({"path", "sha256", "sha512"})), extra  # fmt: skip

    def _risk_table(self, run: RunRow) -> Table:
        """One row per file, highest level first, with the reasons."""
        order = {
            RiskLevel.HIGH: 0,
            RiskLevel.MEDIUM: 1,
            RiskLevel.UNKNOWN: 2,
            RiskLevel.LOW: 3,
        }
        files = {
            r.rel_path: r for r in FileRecordRepository(self._db, self._audit).list_for_run(run.id)
        }
        rows = [
            {
                "path": r.rel_path,
                "level": r.level.value,
                "reasons": "; ".join(
                    f"{factor_text(f['code'])} [{f['weight']}]"
                    + (f": {f['detail']}" if f["detail"] else "")
                    for f in r.factors
                )
                or "none of the selected checks applies",
                "sha256": files[r.rel_path].hashes.get(HashAlgorithm.SHA256),
            }
            for r in sorted(
                RiskRepository(self._db).list_for_run(run.id),
                key=lambda r: (order[r.level], r.rel_path),
            )
        ]
        return Table(
            "Risk levels",
            [("path", "Path"), ("level", "Level"), ("reasons", "Reasons"), ("sha256", "SHA-256")],
            rows,
            note="High: a strong factor or two warnings. Medium: a warning or two hints. Low: "
            "the checks that ran found nothing remarkable; not proof that the file is safe. "
            "Unknown: not readable, a check failed, or no check applied.",
            mono=frozenset({"path", "sha256"}),
            wide=frozenset({"path", "reasons", "sha256"}),
        )

    def _changes_table(self, run: RunRow) -> Table:
        baseline_id = str(
            run.parameters.get("baseline_run_id")
            or run.parameters.get("old_snapshot_run_id")
            or ""
        )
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

    def _pe_tables(self, run: RunRow) -> list[Table]:
        """PE details and signature results of a run, when it has any."""
        tables: list[Table] = []
        pe = PeInfoRepository(self._db).list_for_run(run.id)
        if pe:
            rows = [
                {"path": path, "machine": i["machine"], "subsystem": i["subsystem"],
                 "is_dll": i["is_dll"], "compile_ts": i["compile_ts"] or None,
                 "file_version": i["version_info"].get("FileVersion"),
                 "company": i["version_info"].get("CompanyName"),
                 "sections": len(i["sections"]), "imports": len(i["imports"]),
                 "exports": i["exports_count"]}
                for path, i in pe.items()
            ]  # fmt: skip
            tables.append(Table(
                "PE files",
                [("path", "Path"), ("machine", "Machine"), ("subsystem", "Subsystem"),
                 ("is_dll", "DLL"), ("compile_ts", "Linker time (epoch)"),
                 ("file_version", "File version"), ("company", "Company"),
                 ("sections", "Sections"), ("imports", "Imported DLLs"), ("exports", "Exports")],
                rows, mono=frozenset({"path"}), wide=frozenset({"path"}),
            ))  # fmt: skip
        sigs = SignatureRepository(self._db).list_for_run(run.id)
        if sigs:
            checked = bool(run.parameters.get("revocation_checked"))
            tables.append(signature_table(sigs, checked))
        return tables

    def _yara_tables(self, run: RunRow) -> list[Table]:
        """Matches, the rule files that ran and files that were not scanned."""
        p = run.parameters
        matches = YaraRepository(self._db).list_for_run(run.id)
        rows = [
            {"path": m.rel_path, "rule": m.rule_name, "namespace": m.namespace, "tags": m.tags,
             "meta": ", ".join(f"{k}={v}" for k, v in sorted(m.meta.get("meta", {}).items()))
             or None,
             "strings": ", ".join(f"{s['identifier']}@{s['offset']}"
                                  for s in m.meta.get("strings", [])) or None}
            for m in matches
        ]  # fmt: skip
        tables = [
            Table(
                "YARA matches",
                [("path", "Path"), ("rule", "Rule"), ("namespace", "Rule file"),
                 ("tags", "Tags"), ("meta", "Meta"), ("strings", "Strings (first 20)")],
                rows,
                note="A match means a rule matched, not that the file is malicious. "
                f"Rule set SHA-256: {p.get('ruleset_sha256')}.",
                mono=frozenset({"path", "strings"}), wide=frozenset({"path", "meta", "strings"}),
            ),
            Table(
                "YARA rule files",
                [("namespace", "Rule file"), ("sha256", "SHA-256")],
                list(p.get("rule_files", [])),
                note=f"{p.get('rule_count')} rules, {p.get('engine')}, "
                f"timeout {p.get('timeout_s')} s per file, files over "
                f"{p.get('max_bytes')} bytes not scanned. includes are disabled.",
                mono=frozenset({"namespace", "sha256"}), wide=frozenset({"sha256"}),
            ),
        ]  # fmt: skip
        problems = run.summary.get("problems", []) if run.summary else []
        if problems:
            tables.append(Table(
                "Files not scanned",
                [("rel_path", "Path"), ("problem", "Reason")], list(problems),
                mono=frozenset({"rel_path"}), wide=frozenset({"rel_path", "problem"}),
            ))  # fmt: skip
        return tables

    def _version_tables(self, run: RunRow) -> list[Table]:
        header = VersionComparisonRepository(self._db).get(run.id)
        if header is None:
            return []
        diffs = header.summary.get("pe_diffs", {})
        rows = [
            {"path": path, "field": c["field"], "old": c["old"], "new": c["new"]}
            for path, changes in sorted(diffs.items())
            for c in changes
        ]
        tables = [Table(
            f"PE differences ({header.old_label or 'old'} -> {header.new_label or 'new'})",
            [("path", "Path"), ("field", "Field"), ("old", "Old"), ("new", "New")], rows,
            note="Only modified PE files are compared structurally.",
            mono=frozenset({"path"}), wide=frozenset({"path", "old", "new"}),
        )]  # fmt: skip
        sig_changes = header.summary.get("signature_changes", {})
        if sig_changes:
            tables.append(Table(
                "Signature status changes",
                [("path", "Path"), ("old", "Old"), ("new", "New")],
                [{"path": p, **v} for p, v in sorted(sig_changes.items())],
                mono=frozenset({"path"}), wide=frozenset({"path"}),
            ))  # fmt: skip
        return tables + self._pe_tables(run)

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
            # A fresh, exclusively created temporary file: a file or link that someone
            # placed in the folder beforehand is never written through.
            handle, partial = tempfile.mkstemp(prefix=f".{stem}.", suffix=".partial", dir=folder)
            os.close(handle)
            try:
                _WRITERS[fmt](report, partial)
                digest = file_sha256(partial)  # hash what was written, before it is visible
                final = _publish(partial, folder, f"{stem}.{fmt.value}")
            finally:
                if os.path.lexists(partial):
                    os.remove(partial)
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


def _publish(partial: str, folder: str, name: str) -> str:
    """Give ``partial`` its final name without ever replacing an existing file."""
    while True:
        final = _free_name(folder, name)
        try:
            os.link(partial, final)  # fails if the name was taken meanwhile
        except FileExistsError:
            continue
        except OSError:  # no hard links here (e.g. FAT): check, then rename
            if os.path.lexists(final):
                continue
            os.replace(partial, final)
            return final
        os.remove(partial)
        return final


def _free_name(folder: str, name: str) -> str:
    stem, ext = os.path.splitext(name)
    candidate = os.path.join(folder, name)
    n = 2
    while os.path.lexists(candidate):
        candidate = os.path.join(folder, f"{stem}-{n}{ext}")
        n += 1
    return candidate
