"""Row hashes for result tables.

``row_hash`` is the SHA-256 of the canonical JSON of the row's content columns
(every column except ``id`` and ``row_hash``). The verifier recomputes it to
detect rows edited behind the application's back.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from typing import Any

from asgard.core.canonical import hash_mapping
from asgard.core.text import safe_value

# Content columns per table. Keep in sync with migrations; tests check this.
HASHED_COLUMNS: dict[str, tuple[str, ...]] = {
    "baselines": (
        "run_id", "name", "root_path", "algorithm", "file_count", "manifest_digest", "created_at",
    ),
    "file_records": (
        "run_id", "rel_path", "entry_type", "read_status", "size", "sha256", "sha512",
        "mtime_ns", "atime_ns", "ctime_ns", "birthtime_ns", "mode", "uid", "gid", "owner",
        "grp", "readonly", "unsupported", "symlink_target", "mime_type", "error_code",
        "error_message",
    ),
    "change_items": (
        "run_id", "rel_path", "change_type", "old_record_id", "new_record_id",
        "changed_fields_json",
    ),
    "version_comparisons": (
        "run_id", "old_root", "new_root", "old_label", "new_label", "summary_json",
    ),
    "pe_info": (
        "file_record_id", "machine", "compile_ts", "subsystem", "is_dll", "sections_json",
        "imports_json", "exports_count", "version_info_json",
    ),
    "signature_results": (
        "file_record_id", "status", "signer_subject", "issuer", "serial", "not_before",
        "not_after", "countersigned_at", "method", "detail",
    ),
    "evidence_items": (
        "run_id", "case_label", "source_path", "access_mode", "pre_sha256", "pre_sha512",
        "post_sha256", "post_sha512", "pre_at", "post_at", "integrity_status",
    ),
    "yara_matches": (
        "file_record_id", "ruleset_sha256", "rule_name", "namespace", "tags", "meta_json",
    ),
    "risk_results": ("file_record_id", "level", "factors_json"),
}  # fmt: skip

# Tables whose rows belong to a run directly (run_id) or through file_records.
RUN_TABLES = ("baselines", "file_records", "change_items", "version_comparisons", "evidence_items")
FILE_RECORD_TABLES = ("pe_info", "signature_results", "yara_matches", "risk_results")


def compute_row_hash(table: str, row: Mapping[str, Any] | sqlite3.Row) -> str:
    """Hash the content columns of ``row`` for ``table``."""
    columns = HASHED_COLUMNS[table]
    return hash_mapping({col: row[col] for col in columns})


def insert_hashed(conn: sqlite3.Connection, table: str, values: Mapping[str, Any]) -> int:
    """Insert ``values`` plus their ``row_hash`` and return the new row id.

    Only known content columns are accepted, so typos fail loudly.
    """
    columns = HASHED_COLUMNS[table]
    unknown = set(values) - set(columns)
    if unknown:
        raise KeyError(f"unknown columns for {table}: {sorted(unknown)}")
    full = {col: safe_value(values.get(col)) for col in columns}
    full["row_hash"] = hash_mapping(full)
    names = ", ".join(full)
    marks = ", ".join(f":{c}" for c in full)
    cursor = conn.execute(f"INSERT INTO {table} ({names}) VALUES ({marks})", full)
    return int(cursor.lastrowid or 0)
