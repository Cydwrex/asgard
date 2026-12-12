"""Shared fixtures."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from asgard.core.session import AnalysisSession
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database


@pytest.fixture
def sample_tree(tmp_path: Path) -> Path:
    """A small directory tree::

    root/
      a.txt            "alpha"
      b.bin            4 KiB of bytes
      empty.txt        ""
      sub/
        c.txt          "charlie"
        deeper/
          d.txt        "delta"
    """
    root = tmp_path / "root"
    (root / "sub" / "deeper").mkdir(parents=True)
    (root / "a.txt").write_bytes(b"alpha")
    (root / "b.bin").write_bytes(bytes(range(256)) * 16)
    (root / "empty.txt").write_bytes(b"")
    (root / "sub" / "c.txt").write_bytes(b"charlie")
    (root / "sub" / "deeper" / "d.txt").write_bytes(b"delta")
    return root


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    """A migrated database file in a temporary folder."""
    database = Database(tmp_path / "asgard.db")
    yield database
    database.close()


@pytest.fixture
def audit(db: Database) -> AuditLog:
    """Audit log bound to the temporary database."""
    return AuditLog(db)


@pytest.fixture
def session() -> AnalysisSession:
    """A fresh analysis session."""
    return AnalysisSession(actor="tester")
