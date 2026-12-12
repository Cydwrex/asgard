"""SQLite connection handling and schema migrations.

One :class:`Database` object owns one connection and must be used from the
thread that created it. Background workers open their own ``Database`` on
the same file; SQLite's ``BEGIN IMMEDIATE`` serialises writers, which also
keeps the audit hash chain in order.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from importlib import resources
from pathlib import Path

from asgard import __version__
from asgard.core.timeutil import utc_now_iso

_MIGRATION_NAME = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")


def _migrations() -> list[tuple[int, str]]:
    """Return ``(version, sql)`` for every bundled migration, in order."""
    folder = resources.files("asgard.storage").joinpath("migrations")
    found: list[tuple[int, str]] = []
    for entry in folder.iterdir():
        match = _MIGRATION_NAME.match(entry.name)
        if match:
            found.append((int(match.group(1)), entry.read_text(encoding="utf-8")))
    found.sort()
    return found


class Database:
    """Thin wrapper around :class:`sqlite3.Connection` with safe defaults."""

    def __init__(self, path: str | Path, *, migrate: bool = True) -> None:
        self.path = str(path)
        # isolation_level=None: we issue BEGIN/COMMIT ourselves.
        self.conn = sqlite3.connect(self.path, isolation_level=None, timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA synchronous = FULL")
        if self.path != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")
        if migrate:
            self.migrate()

    # ------------------------------------------------------------ lifecycle

    def close(self) -> None:
        """Close the connection."""
        self.conn.close()

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ----------------------------------------------------------- migrations

    def schema_version(self) -> int:
        """Highest applied schema version, 0 for an empty database."""
        exists = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_meta'"
        ).fetchone()
        if not exists:
            return 0
        row = self.conn.execute("SELECT MAX(version) FROM schema_meta").fetchone()
        return int(row[0] or 0)

    def migrate(self) -> int:
        """Apply pending migrations atomically; return the resulting version."""
        current = self.schema_version()
        for version, sql in _migrations():
            if version <= current:
                continue
            # executescript() commits any open transaction first, so the whole
            # migration (DDL + bookkeeping row) is wrapped in one explicit transaction.
            stamp = utc_now_iso().replace("'", "")
            app = __version__.replace("'", "")
            self.conn.executescript(
                "BEGIN IMMEDIATE;\n"
                f"{sql}\n"
                "INSERT INTO schema_meta (version, applied_at, app_version) "
                f"VALUES ({version}, '{stamp}', '{app}');\n"
                "COMMIT;"
            )
            current = version
        return current

    # --------------------------------------------------------- transactions

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """``BEGIN IMMEDIATE`` ... ``COMMIT``; rolls back on any exception."""
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        self.conn.execute("COMMIT")

    def integrity_check(self) -> list[str]:
        """Run ``PRAGMA integrity_check``; returns ``["ok"]`` for a healthy file."""
        return [str(row[0]) for row in self.conn.execute("PRAGMA integrity_check")]
