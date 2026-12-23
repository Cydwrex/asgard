"""Append-only, hash-chained audit log.

Each entry stores ``prev_hash`` (the previous entry's hash, 64 zeros for the
first entry) and::

    entry_hash = SHA256( prev_hash || canonical_json({
        "seq", "ts_utc", "run_id", "actor", "event_type", "payload"
    }) )

Editing, inserting or removing any entry in the middle breaks the chain from
that point on; :meth:`AuditLog.verify` reports the first broken ``seq``.
Removing entries from the *end* cannot be seen from the chain alone, so every
report records the chain head (last ``seq`` + ``entry_hash``); comparing a
saved head with the database reveals truncation or a rewritten chain.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from asgard.core.canonical import GENESIS_HASH, canonical_json, sha256_hex
from asgard.core.session import current_actor
from asgard.core.text import safe_value
from asgard.core.timeutil import utc_now_iso
from asgard.storage.database import Database


class AuditEvent:
    """Well-known event types (free-form strings are allowed too)."""

    APP_STARTED = "APP_STARTED"
    RUN_STARTED = "RUN_STARTED"
    RUN_FINISHED = "RUN_FINISHED"
    RUN_SEALED = "RUN_SEALED"
    FILE_ERROR = "FILE_ERROR"
    REPORT_EXPORTED = "REPORT_EXPORTED"
    EVIDENCE_HASHED = "EVIDENCE_HASHED"
    EVIDENCE_COPIED = "EVIDENCE_COPIED"
    EVIDENCE_RESULT = "EVIDENCE_RESULT"
    INTEGRITY_VERIFIED = "INTEGRITY_VERIFIED"
    SETTINGS_CHANGED = "SETTINGS_CHANGED"
    MONITOR_ADDED = "MONITOR_ADDED"
    MONITOR_ALERT = "MONITOR_ALERT"
    MONITOR_CHANGED = "MONITOR_CHANGED"
    MONITOR_REMOVED = "MONITOR_REMOVED"


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """One stored audit record."""

    seq: int
    ts_utc: str
    run_id: str | None
    actor: str
    event_type: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True, slots=True)
class ChainHead:
    """Last entry of the chain; written into reports as an external anchor."""

    seq: int
    entry_hash: str


@dataclass(frozen=True, slots=True)
class ChainVerification:
    """Result of :meth:`AuditLog.verify`."""

    ok: bool
    entries_checked: int
    first_broken_seq: int | None
    reason: str | None
    head: ChainHead


def compute_entry_hash(
    prev_hash: str,
    seq: int,
    ts_utc: str,
    run_id: str | None,
    actor: str,
    event_type: str,
    payload: dict[str, Any],
) -> str:
    """Hash formula of the chain (part of the on-disk format)."""
    body = canonical_json(
        {
            "seq": seq,
            "ts_utc": ts_utc,
            "run_id": run_id,
            "actor": actor,
            "event_type": event_type,
            "payload": payload,
        }
    )
    return sha256_hex(prev_hash + body)


class AuditLog:
    """Writes and verifies the audit chain stored in ``audit_log``."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def append(
        self,
        event_type: str,
        payload: dict[str, Any] | None = None,
        *,
        run_id: str | None = None,
        actor: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> AuditEntry:
        """Append one entry.

        Pass ``conn`` when already inside :meth:`Database.transaction` so the
        entry commits atomically with the data it describes; otherwise a
        transaction of its own is used.
        """
        if conn is not None:
            return self._append(conn, event_type, payload or {}, run_id, actor)
        with self._db.transaction() as tx:
            return self._append(tx, event_type, payload or {}, run_id, actor)

    def _append(
        self,
        conn: sqlite3.Connection,
        event_type: str,
        payload: dict[str, Any],
        run_id: str | None,
        actor: str | None,
    ) -> AuditEntry:
        last = conn.execute(
            "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        seq = 1 if last is None else int(last["seq"]) + 1
        prev_hash = GENESIS_HASH if last is None else str(last["entry_hash"])
        ts = utc_now_iso()
        who = actor or current_actor()
        payload_json = canonical_json(safe_value(payload))
        clean_payload = json.loads(payload_json)  # exactly what will be re-read later
        entry_hash = compute_entry_hash(prev_hash, seq, ts, run_id, who, event_type, clean_payload)
        conn.execute(
            "INSERT INTO audit_log (seq, ts_utc, run_id, actor, event_type, payload_json,"
            " prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (seq, ts, run_id, who, event_type, payload_json, prev_hash, entry_hash),
        )
        return AuditEntry(seq, ts, run_id, who, event_type, clean_payload, prev_hash, entry_hash)

    def head(self) -> ChainHead:
        """Current chain head (``seq`` 0 and the genesis hash for an empty log)."""
        row = self._db.conn.execute(
            "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return ChainHead(0, GENESIS_HASH)
        return ChainHead(int(row["seq"]), str(row["entry_hash"]))

    def entries(self, run_id: str | None = None) -> list[AuditEntry]:
        """All entries in order, optionally only those of one run."""
        sql = "SELECT * FROM audit_log"
        params: tuple[Any, ...] = ()
        if run_id is not None:
            sql += " WHERE run_id = ?"
            params = (run_id,)
        rows = self._db.conn.execute(sql + " ORDER BY seq", params).fetchall()
        return [
            AuditEntry(
                int(r["seq"]),
                r["ts_utc"],
                r["run_id"],
                r["actor"],
                r["event_type"],
                json.loads(r["payload_json"]),
                r["prev_hash"],
                r["entry_hash"],
            )
            for r in rows
        ]

    def verify(self, expected_head: ChainHead | None = None) -> ChainVerification:
        """Recompute the whole chain.

        Checks, in order, for every entry: ``seq`` continuity (1, 2, 3, ...),
        canonical payload text, ``prev_hash`` link and recomputed hash. If
        ``expected_head`` (for example taken from an earlier report) is given,
        the stored chain must still contain that exact entry.
        """
        expected_prev = GENESIS_HASH
        expected_seq = 1
        checked = 0
        rows = self._db.conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
        for row in rows:
            seq = int(row["seq"])
            problem = self._check_row(row, expected_seq, expected_prev)
            if problem is not None:
                return ChainVerification(False, checked, seq, problem, self.head())
            expected_prev = str(row["entry_hash"])
            expected_seq += 1
            checked += 1

        head = self.head()
        if expected_head is not None and expected_head.seq > 0:
            stored = self._db.conn.execute(
                "SELECT entry_hash FROM audit_log WHERE seq = ?", (expected_head.seq,)
            ).fetchone()
            if stored is None:
                return ChainVerification(
                    False, checked, expected_head.seq,
                    "chain is shorter than the saved head (entries removed)", head,
                )  # fmt: skip
            if str(stored["entry_hash"]) != expected_head.entry_hash:
                return ChainVerification(
                    False, checked, expected_head.seq,
                    "saved head does not match (chain was rewritten)", head,
                )  # fmt: skip
        return ChainVerification(True, checked, None, None, head)

    @staticmethod
    def _check_row(row: sqlite3.Row, expected_seq: int, expected_prev: str) -> str | None:
        seq = int(row["seq"])
        if seq != expected_seq:
            return f"sequence gap: expected {expected_seq}, found {seq}"
        try:
            payload = json.loads(row["payload_json"])
        except (TypeError, ValueError):
            return "payload is not valid JSON"
        if canonical_json(payload) != row["payload_json"]:
            return "payload is not in canonical form (modified outside Asgard)"
        if row["prev_hash"] != expected_prev:
            return "prev_hash does not link to the previous entry"
        recomputed = compute_entry_hash(
            expected_prev, seq, row["ts_utc"], row["run_id"], row["actor"],
            row["event_type"], payload,
        )  # fmt: skip
        if recomputed != row["entry_hash"]:
            return "entry_hash does not match its content"
        return None
