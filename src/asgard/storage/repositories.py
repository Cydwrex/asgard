"""Repositories: the only code that writes analysis data to the database."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from asgard.core.canonical import canonical_json, sha256_hex
from asgard.core.diff_engine import ChangeItem
from asgard.core.enums import (
    AccessMode,
    ChangeType,
    EntryType,
    HashAlgorithm,
    IntegrityStatus,
    ReadStatus,
    ReportFormat,
    RiskLevel,
    RunStatus,
    RunType,
)
from asgard.core.errors import IntegrityViolationError
from asgard.core.models import FileMetadata, FileRecord
from asgard.core.session import AnalysisSession
from asgard.core.text import safe_text, safe_value
from asgard.core.timeutil import utc_now_iso
from asgard.storage.audit import AuditEvent, AuditLog
from asgard.storage.database import Database
from asgard.storage.rowhash import FILE_RECORD_TABLES, RUN_TABLES, insert_hashed


@dataclass(frozen=True, slots=True)
class RunRow:
    """A row of ``analysis_runs``."""

    id: str
    run_type: RunType
    status: RunStatus
    target_path: str
    hash_algorithms: tuple[HashAlgorithm, ...]
    started_at: str
    finished_at: str | None
    result_digest: str | None
    sealed_at: str | None
    summary: dict[str, Any] | None
    parameters: dict[str, Any]
    actor: str = ""
    environment: dict[str, Any] = field(default_factory=dict)

    @property
    def sealed(self) -> bool:
        """True once the run can no longer change."""
        return self.sealed_at is not None


def compute_result_digest(conn: sqlite3.Connection, run_id: str) -> tuple[str, int]:
    """Digest over every result row of a run.

    Lines ``"<table>:<id>:<row_hash>"`` ordered by table name then id are
    hashed together. Returns the digest and the number of rows covered.
    """
    lines: list[str] = []
    for table in sorted(RUN_TABLES + FILE_RECORD_TABLES):
        if table in RUN_TABLES:
            sql = f"SELECT id, row_hash FROM {table} WHERE run_id = ? ORDER BY id"
        else:
            sql = (
                f"SELECT t.id, t.row_hash FROM {table} t "
                "JOIN file_records f ON f.id = t.file_record_id "
                "WHERE f.run_id = ? ORDER BY t.id"
            )
        lines.extend(f"{table}:{r[0]}:{r[1]}" for r in conn.execute(sql, (run_id,)))
    return sha256_hex("\n".join(lines)), len(lines)


class RunRepository:
    """Creates, finishes and seals analysis runs."""

    def __init__(self, db: Database, audit: AuditLog) -> None:
        self._db = db
        self._audit = audit

    def create(
        self,
        session: AnalysisSession,
        run_type: RunType,
        target_path: str,
        algorithms: Iterable[HashAlgorithm],
        parameters: Mapping[str, Any] | None = None,
    ) -> str:
        """Insert a RUNNING run and log ``RUN_STARTED``; returns the run id."""
        env = session.environment
        algos = ",".join(a.value for a in algorithms)
        target_path = safe_text(target_path)
        params = safe_value(dict(parameters or {}))
        with self._db.transaction() as tx:
            tx.execute(
                "INSERT INTO analysis_runs (id, run_type, status, target_path, hash_algorithms,"
                " actor, os_name, os_version, hostname, app_version, environment_json,"
                " parameters_json, started_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    session.run_id, run_type.value, RunStatus.RUNNING.value, target_path, algos,
                    session.actor, env.os_name, env.os_version, env.hostname, env.app_version,
                    canonical_json(env.as_dict()), canonical_json(params), session.started_at,
                ),
            )  # fmt: skip
            self._audit.append(
                AuditEvent.RUN_STARTED,
                {"run_type": run_type.value, "target_path": target_path,
                 "hash_algorithms": algos, "parameters": params},
                run_id=session.run_id, actor=session.actor, conn=tx,
            )  # fmt: skip
        return session.run_id

    def finish(
        self, run_id: str, status: RunStatus, summary: Mapping[str, Any] | None = None
    ) -> None:
        """Record the end of a run and log ``RUN_FINISHED``."""
        finished = utc_now_iso()
        summary_json = canonical_json(safe_value(dict(summary or {})))
        with self._db.transaction() as tx:
            cur = tx.execute(
                "UPDATE analysis_runs SET status = ?, finished_at = ?, summary_json = ?"
                " WHERE id = ? AND finished_at IS NULL",
                (status.value, finished, summary_json, run_id),
            )
            if cur.rowcount != 1:
                raise IntegrityViolationError(f"run {run_id} does not exist or already finished")
            self._audit.append(
                AuditEvent.RUN_FINISHED,
                {"status": status.value, "summary": json.loads(summary_json)},
                run_id=run_id, conn=tx,
            )  # fmt: skip

    def seal(self, run_id: str) -> str:
        """Freeze a finished run: store its result digest and log ``RUN_SEALED``.

        After this, database triggers reject any change to the run's rows.
        Returns the result digest.
        """
        with self._db.transaction() as tx:
            row = tx.execute(
                "SELECT finished_at, sealed_at FROM analysis_runs WHERE id = ?", (run_id,)
            ).fetchone()
            if row is None:
                raise IntegrityViolationError(f"run {run_id} does not exist")
            if row["finished_at"] is None:
                raise IntegrityViolationError("a run must be finished before it is sealed")
            if row["sealed_at"] is not None:
                raise IntegrityViolationError(f"run {run_id} is already sealed")
            digest, count = compute_result_digest(tx, run_id)
            sealed_at = utc_now_iso()
            tx.execute(
                "UPDATE analysis_runs SET result_digest = ?, sealed_at = ? WHERE id = ?",
                (digest, sealed_at, run_id),
            )
            self._audit.append(
                AuditEvent.RUN_SEALED,
                {"result_digest": digest, "rows": count, "sealed_at": sealed_at},
                run_id=run_id, conn=tx,
            )  # fmt: skip
        return digest

    def get(self, run_id: str) -> RunRow | None:
        """Load one run."""
        r = self._db.conn.execute("SELECT * FROM analysis_runs WHERE id = ?", (run_id,)).fetchone()
        return None if r is None else self._to_row(r)

    def list_recent(self, limit: int = 200, run_type: RunType | None = None) -> list[RunRow]:
        """Most recent runs first."""
        sql = "SELECT * FROM analysis_runs"
        params: list[Any] = []
        if run_type is not None:
            sql += " WHERE run_type = ?"
            params.append(run_type.value)
        sql += " ORDER BY started_at DESC LIMIT ?"
        params.append(limit)
        return [self._to_row(r) for r in self._db.conn.execute(sql, params)]

    @staticmethod
    def _to_row(r: sqlite3.Row) -> RunRow:
        return RunRow(
            id=r["id"],
            run_type=RunType(r["run_type"]),
            status=RunStatus(r["status"]),
            target_path=r["target_path"],
            hash_algorithms=tuple(HashAlgorithm(a) for a in r["hash_algorithms"].split(",") if a),
            started_at=r["started_at"],
            finished_at=r["finished_at"],
            result_digest=r["result_digest"],
            sealed_at=r["sealed_at"],
            summary=json.loads(r["summary_json"]) if r["summary_json"] else None,
            parameters=json.loads(r["parameters_json"]),
            actor=r["actor"],
            environment=json.loads(r["environment_json"]) if r["environment_json"] else {},
        )


def _record_values(run_id: str, rec: FileRecord) -> dict[str, Any]:
    m = rec.metadata
    return {
        "run_id": run_id,
        "rel_path": rec.rel_path,
        "entry_type": rec.entry_type.value,
        "read_status": rec.read_status.value,
        "size": m.size if m else None,
        "sha256": rec.hashes.get(HashAlgorithm.SHA256),
        "sha512": rec.hashes.get(HashAlgorithm.SHA512),
        "mtime_ns": m.mtime_ns if m else None,
        "atime_ns": m.atime_ns if m else None,
        "ctime_ns": m.ctime_ns if m else None,
        "birthtime_ns": m.birthtime_ns if m else None,
        "mode": m.mode if m else None,
        "uid": m.uid if m else None,
        "gid": m.gid if m else None,
        "owner": m.owner if m else None,
        "grp": m.group if m else None,
        "readonly": None if m is None or m.readonly is None else int(m.readonly),
        "unsupported": canonical_json(list(m.unsupported)) if m else None,
        "symlink_target": rec.symlink_target,
        "mime_type": rec.mime_type,
        "error_code": rec.error_code,
        "error_message": rec.error_message,
    }


class FileRecordRepository:
    """Stores and loads :class:`FileRecord` rows of a run."""

    def __init__(self, db: Database, audit: AuditLog) -> None:
        self._db = db
        self._audit = audit

    def add_many(self, run_id: str, records: Iterable[FileRecord], batch_size: int = 500) -> int:
        """Insert records in batches; each failed entry is also logged as ``FILE_ERROR``.

        Returns the number of rows written.
        """
        written = 0
        batch: list[FileRecord] = []

        def flush() -> None:
            nonlocal written
            with self._db.transaction() as tx:
                for rec in batch:
                    insert_hashed(tx, "file_records", _record_values(run_id, rec))
                    if rec.read_status is ReadStatus.ERROR:
                        self._audit.append(
                            AuditEvent.FILE_ERROR,
                            {"rel_path": rec.rel_path, "error_code": rec.error_code,
                             "error_message": rec.error_message},
                            run_id=run_id, conn=tx,
                        )  # fmt: skip
            written += len(batch)
            batch.clear()

        for rec in records:
            batch.append(rec)
            if len(batch) >= batch_size:
                flush()
        if batch:
            flush()
        return written

    def list_for_run(self, run_id: str) -> list[FileRecord]:
        """Load all records of a run ordered by path."""
        rows = self._db.conn.execute(
            "SELECT * FROM file_records WHERE run_id = ? ORDER BY rel_path", (run_id,)
        ).fetchall()
        return [self._to_record(r) for r in rows]

    @staticmethod
    def _to_record(r: sqlite3.Row) -> FileRecord:
        metadata = None
        if r["mtime_ns"] is not None:
            metadata = FileMetadata(
                size=r["size"],
                mtime_ns=r["mtime_ns"],
                atime_ns=r["atime_ns"],
                ctime_ns=r["ctime_ns"],
                birthtime_ns=r["birthtime_ns"],
                mode=r["mode"],
                uid=r["uid"],
                gid=r["gid"],
                owner=r["owner"],
                group=r["grp"],
                readonly=None if r["readonly"] is None else bool(r["readonly"]),
                unsupported=tuple(json.loads(r["unsupported"] or "[]")),
            )
        hashes: dict[HashAlgorithm, str] = {}
        if r["sha256"]:
            hashes[HashAlgorithm.SHA256] = r["sha256"]
        if r["sha512"]:
            hashes[HashAlgorithm.SHA512] = r["sha512"]
        return FileRecord(
            rel_path=r["rel_path"],
            entry_type=EntryType(r["entry_type"]),
            read_status=ReadStatus(r["read_status"]),
            metadata=metadata,
            hashes=hashes,
            symlink_target=r["symlink_target"],
            mime_type=r["mime_type"],
            error_code=r["error_code"],
            error_message=r["error_message"],
        )


def _ids_for_run(conn: sqlite3.Connection, run_id: str) -> dict[str, int]:
    rows = conn.execute("SELECT id, rel_path FROM file_records WHERE run_id = ?", (run_id,))
    return {r["rel_path"]: int(r["id"]) for r in rows}


@dataclass(frozen=True, slots=True)
class BaselineRow:
    """A row of ``baselines`` joined with its run."""

    id: int
    run_id: str
    name: str
    root_path: str
    algorithm: str
    file_count: int
    manifest_digest: str
    created_at: str
    run_status: RunStatus
    sealed: bool


class BaselineRepository:
    """Named baselines (one per BASELINE run)."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def add(
        self,
        run_id: str,
        name: str,
        root_path: str,
        algorithms: Iterable[HashAlgorithm],
        file_count: int,
        manifest_digest: str,
    ) -> int:
        """Insert the baseline row (before the run is sealed)."""
        with self._db.transaction() as tx:
            return insert_hashed(tx, "baselines", {
                "run_id": run_id, "name": name, "root_path": root_path,
                "algorithm": ",".join(a.value for a in algorithms), "file_count": file_count,
                "manifest_digest": manifest_digest, "created_at": utc_now_iso(),
            })  # fmt: skip

    def list(self) -> list[BaselineRow]:
        """All baselines, newest first."""
        rows = self._db.conn.execute(
            "SELECT b.*, r.status AS run_status, r.sealed_at FROM baselines b"
            " JOIN analysis_runs r ON r.id = b.run_id ORDER BY b.created_at DESC, b.id DESC"
        ).fetchall()
        return [self._to_row(r) for r in rows]

    def get_by_run(self, run_id: str) -> BaselineRow | None:
        """Baseline of a run, if any."""
        r = self._db.conn.execute(
            "SELECT b.*, r.status AS run_status, r.sealed_at FROM baselines b"
            " JOIN analysis_runs r ON r.id = b.run_id WHERE b.run_id = ?",
            (run_id,),
        ).fetchone()
        return None if r is None else self._to_row(r)

    @staticmethod
    def _to_row(r: sqlite3.Row) -> BaselineRow:
        return BaselineRow(
            id=int(r["id"]), run_id=r["run_id"], name=r["name"], root_path=r["root_path"],
            algorithm=r["algorithm"], file_count=int(r["file_count"]),
            manifest_digest=r["manifest_digest"], created_at=r["created_at"],
            run_status=RunStatus(r["run_status"]), sealed=r["sealed_at"] is not None,
        )  # fmt: skip


@dataclass(frozen=True, slots=True)
class StoredChange:
    """A row of ``change_items``."""

    rel_path: str
    change_type: ChangeType
    old_record_id: int | None
    new_record_id: int | None
    details: dict[str, Any]


class ChangeItemRepository:
    """Comparison results of an INTEGRITY_COMPARE or VERSION_COMPARE run."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def add_many(self, run_id: str, baseline_run_id: str, items: Iterable[ChangeItem]) -> int:
        """Store change items, linking them to the file records of both runs."""
        with self._db.transaction() as tx:
            old_ids = _ids_for_run(tx, baseline_run_id)
            new_ids = _ids_for_run(tx, run_id)
            count = 0
            for item in items:
                insert_hashed(tx, "change_items", {
                    "run_id": run_id, "rel_path": item.rel_path,
                    "change_type": item.change_type.value,
                    "old_record_id": old_ids.get(item.rel_path) if item.old else None,
                    "new_record_id": new_ids.get(item.rel_path) if item.new else None,
                    "changed_fields_json": canonical_json(item.to_json()),
                })  # fmt: skip
                count += 1
        return count

    def list_for_run(self, run_id: str) -> list[StoredChange]:
        """Change items of a run ordered by path."""
        rows = self._db.conn.execute(
            "SELECT * FROM change_items WHERE run_id = ? ORDER BY rel_path", (run_id,)
        ).fetchall()
        return [
            StoredChange(
                r["rel_path"],
                ChangeType(r["change_type"]),
                r["old_record_id"],
                r["new_record_id"],
                json.loads(r["changed_fields_json"]),
            )
            for r in rows
        ]


@dataclass(frozen=True, slots=True)
class EvidenceRow:
    """A row of ``evidence_items``."""

    id: int
    run_id: str
    case_label: str | None
    source_path: str
    access_mode: AccessMode
    pre_hashes: dict[HashAlgorithm, str]
    post_hashes: dict[HashAlgorithm, str]
    pre_at: str | None
    post_at: str | None
    integrity_status: IntegrityStatus


class EvidenceRepository:
    """Evidence items of an EVIDENCE run (written before the run is sealed)."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def add(
        self,
        run_id: str,
        *,
        case_label: str | None,
        source_path: str,
        access_mode: AccessMode,
        pre_hashes: Mapping[HashAlgorithm, str],
        post_hashes: Mapping[HashAlgorithm, str],
        pre_at: str | None,
        post_at: str | None,
        status: IntegrityStatus,
        conn: sqlite3.Connection | None = None,
    ) -> int:
        """Insert one evidence item; ``conn`` joins an open transaction."""
        values = {
            "run_id": run_id, "case_label": case_label, "source_path": source_path,
            "access_mode": access_mode.value,
            "pre_sha256": pre_hashes.get(HashAlgorithm.SHA256),
            "pre_sha512": pre_hashes.get(HashAlgorithm.SHA512),
            "post_sha256": post_hashes.get(HashAlgorithm.SHA256),
            "post_sha512": post_hashes.get(HashAlgorithm.SHA512),
            "pre_at": pre_at, "post_at": post_at, "integrity_status": status.value,
        }  # fmt: skip
        if conn is not None:
            return insert_hashed(conn, "evidence_items", values)
        with self._db.transaction() as tx:
            return insert_hashed(tx, "evidence_items", values)

    def list_for_run(self, run_id: str) -> list[EvidenceRow]:
        """Evidence items of a run in insertion order."""
        rows = self._db.conn.execute(
            "SELECT * FROM evidence_items WHERE run_id = ? ORDER BY id", (run_id,)
        ).fetchall()
        return [self._to_row(r) for r in rows]

    @staticmethod
    def _to_row(r: sqlite3.Row) -> EvidenceRow:
        def pick(prefix: str) -> dict[HashAlgorithm, str]:
            found = {a: r[f"{prefix}_{a.value}"] for a in HashAlgorithm}
            return {a: h for a, h in found.items() if h}

        return EvidenceRow(
            id=int(r["id"]), run_id=r["run_id"], case_label=r["case_label"],
            source_path=r["source_path"], access_mode=AccessMode(r["access_mode"]),
            pre_hashes=pick("pre"), post_hashes=pick("post"), pre_at=r["pre_at"],
            post_at=r["post_at"], integrity_status=IntegrityStatus(r["integrity_status"]),
        )  # fmt: skip


@dataclass(frozen=True, slots=True)
class ReportRow:
    """A row of ``reports``: one exported report file."""

    id: int
    run_id: str
    format: ReportFormat
    file_path: str
    file_sha256: str
    generated_at: str
    audit_seq: int


class ReportRepository:
    """Append-only history of exported reports; every export is also audited."""

    def __init__(self, db: Database, audit: AuditLog) -> None:
        self._db = db
        self._audit = audit

    def add(
        self,
        run_id: str,
        fmt: ReportFormat,
        file_path: str,
        file_sha256: str,
        generated_at: str,
        audit_seq: int,
    ) -> int:
        """Record an exported file and log ``REPORT_EXPORTED`` in the same transaction."""
        file_path = safe_text(file_path)
        with self._db.transaction() as tx:
            cur = tx.execute(
                "INSERT INTO reports (run_id, format, file_path, file_sha256, generated_at,"
                " audit_seq) VALUES (?,?,?,?,?,?)",
                (run_id, fmt.value, file_path, file_sha256, generated_at, audit_seq),
            )
            report_id = int(cur.lastrowid or 0)
            self._audit.append(
                AuditEvent.REPORT_EXPORTED,
                {"report_id": report_id, "format": fmt.value, "file_path": file_path,
                 "file_sha256": file_sha256, "chain_seq_in_report": audit_seq},
                run_id=run_id, conn=tx,
            )  # fmt: skip
        return report_id

    def list(self, run_id: str | None = None) -> list[ReportRow]:
        """Exported reports, newest first (optionally of one run)."""
        sql = "SELECT * FROM reports"
        args: tuple[Any, ...] = ()
        if run_id is not None:
            sql += " WHERE run_id = ?"
            args = (run_id,)
        rows = self._db.conn.execute(sql + " ORDER BY id DESC", args).fetchall()
        return [self._to_row(r) for r in rows]

    def get(self, report_id: int) -> ReportRow | None:
        """One report row."""
        r = self._db.conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        return None if r is None else self._to_row(r)

    @staticmethod
    def _to_row(r: sqlite3.Row) -> ReportRow:
        return ReportRow(
            int(r["id"]), r["run_id"], ReportFormat(r["format"]), r["file_path"],
            r["file_sha256"], r["generated_at"], int(r["audit_seq"]),
        )  # fmt: skip


class PeInfoRepository:
    """PE structure rows (``pe_info``) linked to file records of the same run."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def add_many(self, run_id: str, infos: Mapping[str, Mapping[str, Any]]) -> int:
        """Store ``{rel_path: PEInfo.as_dict()}`` for records of ``run_id`` (before sealing)."""
        with self._db.transaction() as tx:
            ids = _ids_for_run(tx, run_id)
            count = 0
            for rel_path, info in sorted(infos.items()):
                if rel_path not in ids:
                    raise IntegrityViolationError(f"no file record for {rel_path} in {run_id}")
                insert_hashed(tx, "pe_info", {
                    "file_record_id": ids[rel_path], "machine": info["machine"],
                    "compile_ts": info["compile_ts"], "subsystem": info["subsystem"],
                    "is_dll": int(bool(info["is_dll"])),
                    "sections_json": canonical_json(info["sections"]),
                    "imports_json": canonical_json(info["imports"]),
                    "exports_count": len(info["exports"]),
                    "version_info_json": canonical_json(info["version_info"]),
                })  # fmt: skip
                count += 1
        return count

    def list_for_run(self, run_id: str) -> dict[str, dict[str, Any]]:
        """``{rel_path: stored PE fields}`` of a run."""
        rows = self._db.conn.execute(
            "SELECT p.*, f.rel_path FROM pe_info p JOIN file_records f ON f.id = p.file_record_id"
            " WHERE f.run_id = ? ORDER BY f.rel_path",
            (run_id,),
        ).fetchall()
        return {
            r["rel_path"]: {
                "machine": r["machine"],
                "compile_ts": r["compile_ts"],
                "subsystem": r["subsystem"],
                "is_dll": bool(r["is_dll"]),
                "sections": json.loads(r["sections_json"] or "[]"),
                "imports": json.loads(r["imports_json"] or "{}"),
                "exports_count": r["exports_count"],
                "version_info": json.loads(r["version_info_json"] or "{}"),
            }
            for r in rows
        }


@dataclass(frozen=True, slots=True)
class SignatureRow:
    """A row of ``signature_results`` with the file path."""

    rel_path: str
    status: str
    signer_subject: str | None
    issuer: str | None
    serial: str | None
    not_before: str | None
    not_after: str | None
    countersigned_at: str | None
    method: str
    detail: str | None


class SignatureRepository:
    """Authenticode results (``signature_results``) linked to file records."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def add_many(self, run_id: str, results: Mapping[str, Mapping[str, Any]]) -> int:
        """Store ``{rel_path: SignatureResult.as_row()}`` for records of ``run_id``."""
        with self._db.transaction() as tx:
            ids = _ids_for_run(tx, run_id)
            for rel_path, r in sorted(results.items()):
                if rel_path not in ids:
                    raise IntegrityViolationError(f"no file record for {rel_path} in {run_id}")
                insert_hashed(tx, "signature_results", {
                    "file_record_id": ids[rel_path], "status": r["status"],
                    "signer_subject": r.get("signer_subject"), "issuer": r.get("issuer"),
                    "serial": r.get("serial"), "not_before": r.get("not_before"),
                    "not_after": r.get("not_after"),
                    "countersigned_at": r.get("countersigned_at"), "method": r["method"],
                    "detail": r.get("detail"),
                })  # fmt: skip
        return len(results)

    def list_for_run(self, run_id: str) -> list[SignatureRow]:
        """Signature rows of a run ordered by path."""
        rows = self._db.conn.execute(
            "SELECT s.*, f.rel_path FROM signature_results s"
            " JOIN file_records f ON f.id = s.file_record_id WHERE f.run_id = ?"
            " ORDER BY f.rel_path",
            (run_id,),
        ).fetchall()
        return [
            SignatureRow(
                r["rel_path"],
                r["status"],
                r["signer_subject"],
                r["issuer"],
                r["serial"],
                r["not_before"],
                r["not_after"],
                r["countersigned_at"],
                r["method"],
                r["detail"],
            )
            for r in rows
        ]


@dataclass(frozen=True, slots=True)
class VersionComparisonRow:
    """A row of ``version_comparisons``."""

    run_id: str
    old_root: str
    new_root: str
    old_label: str | None
    new_label: str | None
    summary: dict[str, Any]


class VersionComparisonRepository:
    """One ``version_comparisons`` row per VERSION_COMPARE comparison run."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def add(
        self,
        run_id: str,
        old_root: str,
        new_root: str,
        old_label: str | None,
        new_label: str | None,
        summary: Mapping[str, Any],
    ) -> int:
        """Insert the comparison header (before the run is sealed)."""
        with self._db.transaction() as tx:
            return insert_hashed(tx, "version_comparisons", {
                "run_id": run_id, "old_root": old_root, "new_root": new_root,
                "old_label": old_label, "new_label": new_label,
                "summary_json": canonical_json(dict(summary)),
            })  # fmt: skip

    def get(self, run_id: str) -> VersionComparisonRow | None:
        """Comparison header of a run."""
        r = self._db.conn.execute(
            "SELECT * FROM version_comparisons WHERE run_id = ?", (run_id,)
        ).fetchone()
        if r is None:
            return None
        return VersionComparisonRow(
            r["run_id"], r["old_root"], r["new_root"], r["old_label"], r["new_label"],
            json.loads(r["summary_json"]),
        )  # fmt: skip


@dataclass(frozen=True, slots=True)
class YaraMatchRow:
    """A row of ``yara_matches`` with the file path."""

    rel_path: str
    ruleset_sha256: str
    rule_name: str
    namespace: str | None
    tags: str | None
    meta: dict[str, Any]


class YaraRepository:
    """YARA matches (``yara_matches``) linked to file records."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def add_many(
        self, run_id: str, ruleset_sha256: str, matches: Mapping[str, Sequence[Mapping[str, Any]]]
    ) -> int:
        """Store ``{rel_path: [YaraMatch.as_row(), ...]}`` for records of ``run_id``."""
        count = 0
        with self._db.transaction() as tx:
            ids = _ids_for_run(tx, run_id)
            for rel_path, rows in sorted(matches.items()):
                if rel_path not in ids:
                    raise IntegrityViolationError(f"no file record for {rel_path} in {run_id}")
                for r in rows:
                    insert_hashed(tx, "yara_matches", {
                        "file_record_id": ids[rel_path], "ruleset_sha256": ruleset_sha256,
                        "rule_name": r["rule_name"], "namespace": r.get("namespace"),
                        "tags": r.get("tags"), "meta_json": r.get("meta_json"),
                    })  # fmt: skip
                    count += 1
        return count

    def list_for_run(self, run_id: str) -> list[YaraMatchRow]:
        """Matches of a run ordered by path, namespace and rule."""
        rows = self._db.conn.execute(
            "SELECT y.*, f.rel_path FROM yara_matches y"
            " JOIN file_records f ON f.id = y.file_record_id WHERE f.run_id = ?"
            " ORDER BY f.rel_path, y.namespace, y.rule_name, y.id",
            (run_id,),
        ).fetchall()
        return [
            YaraMatchRow(
                r["rel_path"], r["ruleset_sha256"], r["rule_name"], r["namespace"], r["tags"],
                json.loads(r["meta_json"]) if r["meta_json"] else {},
            )
            for r in rows
        ]  # fmt: skip


@dataclass(frozen=True, slots=True)
class RiskRow:
    """A row of ``risk_results`` with the file path."""

    rel_path: str
    level: RiskLevel
    factors: list[dict[str, Any]]


class RiskRepository:
    """Risk levels (``risk_results``) linked to file records."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def add_many(self, run_id: str, results: Mapping[str, Mapping[str, Any]]) -> int:
        """Store ``{rel_path: RiskAssessment.as_row()}`` for records of ``run_id``."""
        with self._db.transaction() as tx:
            ids = _ids_for_run(tx, run_id)
            for rel_path, r in sorted(results.items()):
                if rel_path not in ids:
                    raise IntegrityViolationError(f"no file record for {rel_path} in {run_id}")
                insert_hashed(tx, "risk_results", {
                    "file_record_id": ids[rel_path], "level": r["level"],
                    "factors_json": r["factors_json"],
                })  # fmt: skip
        return len(results)

    def list_for_run(self, run_id: str) -> list[RiskRow]:
        """Risk levels of a run ordered by path."""
        rows = self._db.conn.execute(
            "SELECT k.*, f.rel_path FROM risk_results k"
            " JOIN file_records f ON f.id = k.file_record_id WHERE f.run_id = ?"
            " ORDER BY f.rel_path",
            (run_id,),
        ).fetchall()
        return [
            RiskRow(r["rel_path"], RiskLevel(r["level"]), json.loads(r["factors_json"]))
            for r in rows
        ]


@dataclass(frozen=True, slots=True)
class MonitorRow:
    """A row of ``monitors``: one folder that is checked at regular intervals."""

    id: int
    root_path: str
    baseline_run_id: str
    interval_minutes: int
    enabled: bool
    created_at: str
    last_checked_at: str | None
    last_status: str | None  # MonitorStatus value
    last_counts: dict[str, int]
    last_diff_digest: str | None
    last_run_id: str | None  # run that recorded the current differences


_MONITOR_COLUMNS = frozenset(
    {"baseline_run_id", "enabled", "last_checked_at", "last_status", "last_counts_json",
     "last_diff_digest", "last_run_id"}
)  # fmt: skip


class MonitorRepository:
    """Folder monitoring settings and state.

    These rows are settings, not evidence: they may change and are not sealed. Every
    alert is a sealed run of its own plus an audit entry.
    """

    def __init__(self, db: Database, audit: AuditLog) -> None:
        self._db = db
        self._audit = audit

    def add(self, root_path: str, baseline_run_id: str, interval_minutes: int) -> int:
        """Store a new, enabled monitor."""
        now = utc_now_iso()
        with self._db.transaction() as tx:
            cursor = tx.execute(
                "INSERT INTO monitors (root_path, baseline_run_id, interval_minutes, enabled,"
                " created_at, last_checked_at) VALUES (?, ?, ?, 1, ?, ?)",
                (safe_text(root_path), baseline_run_id, interval_minutes, now, now),
            )
            monitor_id = int(cursor.lastrowid or 0)
            self._audit.append(
                AuditEvent.MONITOR_ADDED,
                {"monitor_id": monitor_id, "root_path": root_path,
                 "baseline_run_id": baseline_run_id, "interval_minutes": interval_minutes},
                conn=tx,
            )  # fmt: skip
        return monitor_id

    def list(self) -> list[MonitorRow]:
        """All monitors in the order they were added."""
        rows = self._db.conn.execute("SELECT * FROM monitors ORDER BY id").fetchall()
        return [self._to_row(r) for r in rows]

    def get(self, monitor_id: int) -> MonitorRow | None:
        """One monitor, or ``None`` if it was removed."""
        r = self._db.conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
        return None if r is None else self._to_row(r)

    def update(
        self,
        monitor_id: int,
        values: Mapping[str, Any],
        event: str | None = None,
        payload: Mapping[str, Any] | None = None,
    ) -> None:
        """Change columns of one monitor; with ``event`` also write an audit entry."""
        unknown = set(values) - _MONITOR_COLUMNS
        if unknown:
            raise KeyError(f"unknown monitor columns: {sorted(unknown)}")
        assignments = ", ".join(f"{name} = :{name}" for name in values)
        with self._db.transaction() as tx:
            tx.execute(
                f"UPDATE monitors SET {assignments} WHERE id = :id", {**values, "id": monitor_id}
            )
            if event is not None:
                self._audit.append(event, {"monitor_id": monitor_id, **(payload or {})}, conn=tx)

    def remove(self, monitor_id: int) -> None:
        """Forget a monitor; its baseline and recorded runs stay."""
        with self._db.transaction() as tx:
            row = tx.execute(
                "SELECT root_path FROM monitors WHERE id = ?", (monitor_id,)
            ).fetchone()
            if row is None:
                return
            tx.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,))
            self._audit.append(
                AuditEvent.MONITOR_REMOVED,
                {"monitor_id": monitor_id, "root_path": row["root_path"]},
                conn=tx,
            )

    @staticmethod
    def _to_row(r: sqlite3.Row) -> MonitorRow:
        return MonitorRow(
            id=int(r["id"]), root_path=r["root_path"], baseline_run_id=r["baseline_run_id"],
            interval_minutes=int(r["interval_minutes"]), enabled=bool(r["enabled"]),
            created_at=r["created_at"], last_checked_at=r["last_checked_at"],
            last_status=r["last_status"],
            last_counts=json.loads(r["last_counts_json"]) if r["last_counts_json"] else {},
            last_diff_digest=r["last_diff_digest"], last_run_id=r["last_run_id"],
        )  # fmt: skip
