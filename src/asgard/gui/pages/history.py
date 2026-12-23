"""Analysis History page: every run, its seal and the audit chain."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import QModelIndex
from PySide6.QtWidgets import QHBoxLayout, QPlainTextEdit, QPushButton, QSplitter, QWidget

from asgard.gui.context import AppContext
from asgard.gui.i18n import N_, tr
from asgard.gui.models import ROW_ROLE, Column, RowTableModel, StatusFilterProxy
from asgard.gui.pages.base import Page, make_table
from asgard.gui.theme.tokens import status_style
from asgard.storage.audit import AuditLog
from asgard.storage.repositories import RunRepository, RunRow
from asgard.storage.verify import IntegrityReport, verify_database

RUN_TYPE_LABELS = {
    "baseline": N_("Baseline"),
    "integrity_compare": N_("Integrity comparison"),
    "version_compare": N_("Version comparison"),
    "evidence": N_("Evidence"),
    "metadata": N_("Metadata"),
    "signature": N_("Signature"),
    "yara": N_("YARA scan"),
    "risk": N_("Risk assessment"),
}


RUN_STATUS_MEANING = {
    "running": N_("Still running (or Asgard was closed while it ran)."),
    "completed": N_("Finished and every entry was read."),
    "completed_with_errors": N_(
        "Finished, but some entries could not be read; they are listed as errors."
    ),
    "cancelled": N_("Stopped by the user; the partial result was kept."),
    "failed": N_("Stopped by an error before it could finish."),
}


def run_status_meaning(status: str, *, sealed: bool) -> str:
    """What a run status means, and whether the record is sealed."""
    text = tr(RUN_STATUS_MEANING[status]) if status in RUN_STATUS_MEANING else status
    if sealed:
        text += " " + tr("The record is sealed: its results can no longer be changed.")
    return text


def run_type_label(value: str) -> str:
    """Readable, translated name of a run type."""
    return tr(RUN_TYPE_LABELS[value]) if value in RUN_TYPE_LABELS else value


def run_rows(runs: list[RunRow]) -> list[dict[str, Any]]:
    """Table rows for runs."""
    return [
        {
            "started_at": r.started_at[:19].replace("T", " "),
            "run_type": run_type_label(r.run_type.value),
            "status": r.status.value,
            "target_path": r.target_path,
            "sealed": tr("sealed") if r.sealed else tr("open"),
            "id": r.id,
            "run": r,
        }
        for r in runs
    ]


def integrity_message(report: IntegrityReport) -> tuple[str, str]:
    """Banner kind and text for a verification report."""
    if report.ok:
        return "success", tr(
            "Database verified: {entries} audit entries, {rows} result rows, "
            "{runs} sealed runs. Chain head #{seq} {hash}…",
            entries=report.chain.entries_checked,
            rows=report.rows_checked,
            runs=report.sealed_runs_checked,
            seq=report.chain.head.seq,
            hash=report.chain.head.entry_hash[:16],
        )
    problems = []
    if not report.chain.ok:
        problems.append(
            tr(
                "audit chain broken at entry #{seq}: {reason}",
                seq=report.chain.first_broken_seq,
                reason=report.chain.reason,
            )
        )
    problems += [f"{f.location}: {f.detail}" for f in report.findings[:5]]
    if report.sqlite_check != ["ok"]:
        problems.append(
            tr("SQLite integrity check: {result}", result="; ".join(report.sqlite_check[:3]))
        )
    more = len(report.findings) - 5
    if more > 0:
        problems.append(tr("... and {count} more", count=more))
    return "error", tr("Integrity check FAILED: {problems}", problems=" | ".join(problems))


class HistoryPage(Page):
    """List of analysis runs with details and database verification."""

    title = "Analysis History"
    subtitle = "Every analysis is recorded with a unique ID and sealed when it ends."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        actions = QHBoxLayout()
        self.verify_button = QPushButton(tr("Verify database integrity"))
        self.verify_button.setObjectName("Primary")
        self.verify_button.clicked.connect(self.verify)
        refresh = QPushButton(tr("Refresh"))
        refresh.clicked.connect(self.refresh)
        actions.addWidget(self.verify_button)
        actions.addWidget(refresh)
        actions.addStretch(1)
        self.layout_.addLayout(actions)

        self.model = RowTableModel(
            [
                Column("started_at", tr("Started (UTC)")),
                Column("run_type", tr("Type")),
                Column("status", tr("Status"), "status"),
                Column("sealed", tr("Seal")),
                Column("target_path", tr("Target"), "mono"),
                Column("id", tr("Run ID"), "mono"),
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
            tr("Select a run to see its parameters, summary and audit trail.")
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
            tr("Run ID: {value}", value=run.id),
            tr("Type: {value}", value=run_type_label(run.run_type.value)),
            tr("Status: {value}", value=status_style(run.status.value).label),
            "  " + run_status_meaning(run.status.value, sealed=run.sealed),
            tr("Target: {value}", value=run.target_path),
            tr("Hash algorithms: {value}", value=", ".join(a.value for a in run.hash_algorithms)),
            tr("Started: {value}", value=run.started_at),
            tr("Finished: {value}", value=run.finished_at or "–"),
            tr("Sealed: {value}", value=run.sealed_at or tr("not sealed")),
            tr("Result digest: {value}", value=run.result_digest or "–"),
            "",
            tr("Parameters:"),
            json.dumps(run.parameters, indent=2, ensure_ascii=False),
            "",
            tr("Summary:"),
            json.dumps(run.summary or {}, indent=2, ensure_ascii=False),
            "",
            tr("Audit trail ({count} entries):", count=len(entries)),
        ]
        lines += [
            "  " + tr("#{seq} {time} {event} by {actor}", seq=e.seq, time=e.ts_utc,
                      event=e.event_type, actor=e.actor)
            for e in entries[:200]
        ]  # fmt: skip
        self.detail.setPlainText("\n".join(lines))
