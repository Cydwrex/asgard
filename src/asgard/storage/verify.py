"""Whole-database integrity verification ("Verify database integrity" in the UI)."""

from __future__ import annotations

from dataclasses import dataclass, field

from asgard.storage.audit import AuditEvent, AuditLog, ChainHead, ChainVerification
from asgard.storage.database import Database
from asgard.storage.repositories import compute_result_digest
from asgard.storage.rowhash import FILE_RECORD_TABLES, HASHED_COLUMNS, RUN_TABLES, compute_row_hash


@dataclass(frozen=True, slots=True)
class Finding:
    """One integrity problem."""

    kind: str  # "row_hash", "result_digest", "seal_event", "sqlite"
    location: str
    detail: str


@dataclass(frozen=True, slots=True)
class IntegrityReport:
    """Outcome of :func:`verify_database`."""

    chain: ChainVerification
    sealed_runs_checked: int
    rows_checked: int
    sqlite_check: list[str]
    findings: list[Finding] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True only if every check passed."""
        return self.chain.ok and not self.findings and self.sqlite_check == ["ok"]


def verify_database(
    db: Database, *, expected_head: ChainHead | None = None, record: bool = False
) -> IntegrityReport:
    """Check the audit chain, every row hash, every sealed run digest and the SQLite file.

    With ``record=True`` the outcome is appended to the audit log
    (``INTEGRITY_VERIFIED``) after the checks.
    """
    audit = AuditLog(db)
    chain = audit.verify(expected_head)
    findings: list[Finding] = []
    rows_checked = 0

    for table in HASHED_COLUMNS:
        for row in db.conn.execute(f"SELECT * FROM {table} ORDER BY id"):
            rows_checked += 1
            if compute_row_hash(table, row) != row["row_hash"]:
                findings.append(
                    Finding("row_hash", f"{table}#{row['id']}", "content does not match row_hash")
                )

    seal_events = {
        e.run_id: e.payload.get("result_digest")
        for e in audit.entries()
        if e.event_type == AuditEvent.RUN_SEALED
    }
    sealed = db.conn.execute(
        "SELECT id, result_digest FROM analysis_runs WHERE sealed_at IS NOT NULL ORDER BY id"
    ).fetchall()
    for run in sealed:
        digest, _count = compute_result_digest(db.conn, run["id"])
        if digest != run["result_digest"]:
            findings.append(
                Finding("result_digest", f"run {run['id']}", "result rows changed after sealing")
            )
        if seal_events.get(run["id"]) != run["result_digest"]:
            findings.append(
                Finding("seal_event", f"run {run['id']}",
                        "stored digest differs from the RUN_SEALED audit entry")
            )  # fmt: skip

    exported = {
        e.payload.get("report_id"): e.payload.get("file_sha256")
        for e in audit.entries()
        if e.event_type == AuditEvent.REPORT_EXPORTED
    }
    for rep in db.conn.execute("SELECT id, file_sha256 FROM reports ORDER BY id"):
        rows_checked += 1
        if exported.get(rep["id"]) != rep["file_sha256"]:
            findings.append(
                Finding("report_event", f"reports#{rep['id']}",
                        "file hash differs from the REPORT_EXPORTED audit entry")
            )  # fmt: skip

    report = IntegrityReport(chain, len(sealed), rows_checked, db.integrity_check(), findings)
    if record:
        audit.append(
            AuditEvent.INTEGRITY_VERIFIED,
            {"ok": report.ok, "entries_checked": chain.entries_checked,
             "rows_checked": rows_checked, "findings": len(findings)},
        )  # fmt: skip
    return report


def verify_run(db: Database, run_id: str) -> list[Finding]:
    """Check one run before its results are reused (for example as a baseline).

    The run must be sealed, its result digest must still match its rows, the
    digest must equal the one in its ``RUN_SEALED`` audit entry, and every
    row hash of its result rows must be intact.
    """
    run = db.conn.execute(
        "SELECT sealed_at, result_digest FROM analysis_runs WHERE id = ?", (run_id,)
    ).fetchone()
    if run is None:
        return [Finding("missing", f"run {run_id}", "run does not exist")]
    if run["sealed_at"] is None:
        return [Finding("unsealed", f"run {run_id}", "run is not sealed")]
    findings: list[Finding] = []
    queries = {t: f"SELECT * FROM {t} WHERE run_id = ?" for t in RUN_TABLES}
    for table in FILE_RECORD_TABLES:  # signatures, PE details, YARA matches, risk levels
        queries[table] = (
            f"SELECT t.* FROM {table} t JOIN file_records f ON f.id = t.file_record_id"
            " WHERE f.run_id = ?"
        )
    for table, sql in queries.items():
        for row in db.conn.execute(sql, (run_id,)):
            if compute_row_hash(table, row) != row["row_hash"]:
                findings.append(
                    Finding("row_hash", f"{table}#{row['id']}", "content does not match row_hash")
                )
    digest, _ = compute_result_digest(db.conn, run_id)
    if digest != run["result_digest"]:
        findings.append(Finding("result_digest", f"run {run_id}", "rows changed after sealing"))
    sealed_events = [
        e.payload.get("result_digest")
        for e in AuditLog(db).entries(run_id)
        if e.event_type == AuditEvent.RUN_SEALED
    ]
    if sealed_events != [run["result_digest"]]:
        findings.append(
            Finding(
                "seal_event", f"run {run_id}", "digest differs from the RUN_SEALED audit entry"
            )
        )
    return findings
