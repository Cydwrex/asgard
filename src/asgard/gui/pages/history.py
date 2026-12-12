"""Analysis History page: every run, its seal and the audit chain."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import QModelIndex
from PySide6.QtWidgets import QHBoxLayout, QPlainTextEdit, QPushButton, QSplitter, QWidget

from asgard.gui.context import AppContext
from asgard.gui.models import ROW_ROLE, Column, RowTableModel, StatusFilterProxy
from asgard.gui.pages.base import Page, make_table
from asgard.storage.audit import AuditLog
from asgard.storage.repositories import RunRepository, RunRow
from asgard.storage.verify import IntegrityReport, verify_database


def run_rows(runs: list[RunRow]) -> list[dict[str, Any]]:
    """Table rows for runs."""
    return [
        {
            "started_at": r.started_at[:19].replace("T", " "),
            "run_type": r.run_type.value,
            "status": r.status.value,
            "target_path": r.target_path,
            "sealed": "sealed" if r.sealed else "open",
            "id": r.id,
            "run": r,
        }
        for r in runs
    ]


def integrity_message(report: IntegrityReport) -> tuple[str, str]:
    """Banner kind and text for a verification report."""
    if report.ok:
        return "success", (
            f"Database verified: {report.chain.entries_checked} audit entries, "
            f"{report.rows_checked} result rows, {report.sealed_runs_checked} sealed runs. "
            f"Chain head #{report.chain.head.seq} {report.chain.head.entry_hash[:16]}…"
        )
    problems = []
    if not report.chain.ok:
        problems.append(
            f"audit chain broken at entry #{report.chain.first_broken_seq}: {report.chain.reason}"
        )
    problems += [f"{f.location}: {f.detail}" for f in report.findings[:5]]
    if report.sqlite_check != ["ok"]:
        problems.append("SQLite integrity check: " + "; ".join(report.sqlite_check[:3]))
    more = len(report.findings) - 5
    if more > 0:
        problems.append(f"... and {more} more")
    return "error", "Integrity check FAILED: " + " | ".join(problems)


class HistoryPage(Page):
    """List of analysis runs with details and database verification."""

    title = "Analysis History"
    subtitle = "Every analysis is recorded with a unique ID and sealed when it ends."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        actions = QHBoxLayout()
        self.verify_button = QPushButton("Verify database integrity")
        self.verify_button.setObjectName("Primary")
        self.verify_button.clicked.connect(self.verify)
        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh)
        actions.addWidget(self.verify_button)
        actions.addWidget(refresh)
        actions.addStretch(1)
        self.layout_.addLayout(actions)

        self.model = RowTableModel(
            [
                Column("started_at", "Started (UTC)"),
                Column("run_type", "Type"),
                Column("status", "Status", "status"),
                Column("sealed", "Seal"),
                Column("target_path", "Target", "mono"),
                Column("id", "Run ID", "mono"),
            ]
        )
        self.proxy = StatusFilterProxy("status")
        self.proxy.setSourceModel(self.model)
        self.table = make_table()
        self.table.setModel(self.proxy)
        self.table.setColumnWidth(0, 150)
        self.table.setColumnWidth(4, 260)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Mono")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText(
            "Select a run to see its parameters, summary and audit trail."
        )
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        self.layout_.addWidget(splitter, 1)

    def refresh(self) -> None:
        """Reload runs."""
        with self.context.open_database() as db:
            runs = RunRepository(db, AuditLog(db)).list_recent(500)
        self.model.set_rows(run_rows(runs))

    def verify(self) -> None:
        """Verify the whole database and record the check in the audit log."""
        with self.context.open_database() as db:
            report = verify_database(db, record=True)
        kind, text = integrity_message(report)
        self.banner.show_message(kind, text)
        self.refresh()

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        if not row:
            self.detail.clear()
            return
        run: RunRow = row["run"]
        with self.context.open_database() as db:
            entries = AuditLog(db).entries(run.id)
        lines = [
            f"Run ID: {run.id}",
            f"Type: {run.run_type.value}",
            f"Status: {run.status.value}",
            f"Target: {run.target_path}",
            f"Hash algorithms: {', '.join(a.value for a in run.hash_algorithms)}",
            f"Started: {run.started_at}",
            f"Finished: {run.finished_at or '–'}",
            f"Sealed: {run.sealed_at or 'not sealed'}",
            f"Result digest: {run.result_digest or '–'}",
            "",
            "Parameters:",
            json.dumps(run.parameters, indent=2, ensure_ascii=False),
            "",
            "Summary:",
            json.dumps(run.summary or {}, indent=2, ensure_ascii=False),
            "",
            f"Audit trail ({len(entries)} entries):",
        ]
        lines += [f"  #{e.seq} {e.ts_utc} {e.event_type} by {e.actor}" for e in entries[:200]]
        self.detail.setPlainText("\n".join(lines))
