"""Reports page: export a sealed run as PDF / JSON / CSV and check exported files later."""

from __future__ import annotations

import os
from typing import Any

from platformdirs import user_documents_dir
from PySide6.QtCore import QModelIndex, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QLabel, QPushButton, QWidget

from asgard.core.enums import ReportFormat
from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.i18n import tr
from asgard.gui.models import ROW_ROLE, Column, RowTableModel
from asgard.gui.pages.base import Page, make_table
from asgard.gui.pages.history import run_rows
from asgard.gui.widgets import Card, PathPicker
from asgard.services.report_service import ExportedReport, ReportService
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import ReportRow, RunRepository

DEFAULT_FORMATS = (ReportFormat.PDF, ReportFormat.JSON)


def default_report_dir() -> str:
    """``<Documents>/Asgard Reports``."""
    return os.path.join(user_documents_dir(), "Asgard Reports")


def report_rows(reports: list[ReportRow]) -> list[dict[str, Any]]:
    """Table rows for exported reports."""
    return [
        {
            "generated_at": r.generated_at[:19].replace("T", " "),
            "format": r.format.value.upper(),
            "run_id": r.run_id,
            "file_path": r.file_path,
            "file_sha256": r.file_sha256,
            "report": r,
        }
        for r in reports
    ]


class ReportsPage(Page):
    """Generate reports for sealed runs and verify exported files."""

    title = "Reports"
    subtitle = "Export analyses as PDF, JSON and CSV. Every file's hash is recorded."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        generate = Card(tr("Generate a report"))
        hint = QLabel(
            tr(
                "Select a finished analysis. The run is integrity-checked before the report is "
                "written; the report contains the audit timeline and the current chain head."
            )
        )
        hint.setWordWrap(True)
        hint.setObjectName("PageSubtitle")
        generate.body.addWidget(hint)
        self.runs_model = RowTableModel(
            [
                Column("started_at", tr("Started (UTC)")),
                Column("run_type", tr("Type")),
                Column("status", tr("Status"), "status"),
                Column("target_path", tr("Target"), "mono"),
                Column("id", tr("Run ID"), "mono"),
            ]
        )
        self.runs_table = make_table()
        self.runs_table.setModel(self.runs_model)
        self.runs_table.setColumnWidth(0, 150)
        self.runs_table.setColumnWidth(3, 300)
        self.runs_table.setMinimumHeight(170)
        generate.body.addWidget(self.runs_table, 1)

        options = QHBoxLayout()
        self.format_boxes: dict[ReportFormat, QCheckBox] = {}
        for fmt in ReportFormat:
            box = QCheckBox(fmt.value.upper())
            box.setChecked(fmt in DEFAULT_FORMATS)
            self.format_boxes[fmt] = box
            options.addWidget(box)
        options.addSpacing(12)
        options.addWidget(QLabel(tr("Save to")))
        self.out_dir = PathPicker(tr("Folder for report files"), allow_file=False,
                                  read_only_hint=False)  # fmt: skip
        self.out_dir.set_path(default_report_dir())
        options.addWidget(self.out_dir, 1)
        self.generate_button = QPushButton(tr("Generate"))
        self.generate_button.setObjectName("Primary")
        self.generate_button.clicked.connect(self.generate)
        options.addWidget(self.generate_button)
        generate.body.addLayout(options)
        self.layout_.addWidget(generate, 3)

        history = Card(tr("Generated reports"))
        self.reports_model = RowTableModel(
            [
                Column("generated_at", tr("Generated (UTC)")),
                Column("format", tr("Format")),
                Column("file_path", tr("File"), "mono"),
                Column("file_sha256", "SHA-256", "mono"),
                Column("run_id", tr("Run ID"), "mono"),
            ]
        )
        self.reports_table = make_table()
        self.reports_table.setModel(self.reports_model)
        self.reports_table.setColumnWidth(0, 150)
        self.reports_table.setColumnWidth(2, 360)
        self.reports_table.setColumnWidth(3, 260)
        self.reports_table.selectionModel().currentRowChanged.connect(self._report_selected)
        history.body.addWidget(self.reports_table, 1)
        actions = QHBoxLayout()
        actions.addStretch(1)
        self.verify_button = QPushButton(tr("Verify file"))
        self.verify_button.setEnabled(False)
        self.verify_button.clicked.connect(self.verify_selected)
        self.open_button = QPushButton(tr("Open folder"))
        self.open_button.setEnabled(False)
        self.open_button.clicked.connect(self._open_folder)
        actions.addWidget(self.verify_button)
        actions.addWidget(self.open_button)
        history.body.addLayout(actions)
        self.layout_.addWidget(history, 2)

        self.context.job_started.connect(lambda _t: self.generate_button.setEnabled(False))
        self.context.job_finished.connect(lambda: self.generate_button.setEnabled(True))

    # ------------------------------------------------------------------ data

    def refresh(self) -> None:
        """Reload sealed runs and exported reports."""
        with self.context.open_database() as db:
            runs = [r for r in RunRepository(db, AuditLog(db)).list_recent(500) if r.sealed]
            reports = ReportService(db).list_reports()
        self.runs_model.set_rows(run_rows(runs))
        self.reports_model.set_rows(report_rows(reports))
        self._report_selected(self.reports_table.currentIndex(), QModelIndex())

    def selected_run_id(self) -> str | None:
        """Run selected in the upper table."""
        index = self.runs_table.currentIndex()
        row = index.data(ROW_ROLE) if index.isValid() else None
        return None if row is None else str(row["id"])

    def selected_formats(self) -> list[ReportFormat]:
        """Ticked formats in display order."""
        return [fmt for fmt, box in self.format_boxes.items() if box.isChecked()]

    # --------------------------------------------------------------- actions

    def generate(self) -> None:
        """Export the selected run in the background."""
        run_id = self.selected_run_id()
        formats = self.selected_formats()
        folder = self.out_dir.path
        if run_id is None:
            self.banner.show_message("warning", tr("Select an analysis to report on."))
            return
        if not formats:
            self.banner.show_message("warning", tr("Tick at least one format."))
            return
        if not folder:
            self.banner.show_message("warning", tr("Choose a folder for the report files."))
            return

        def work(db: Database, _cancel: CancellationToken, _progress: Any) -> list[ExportedReport]:
            return ReportService(db).export(run_id, formats, folder)

        self.banner.hide()
        job = self.context.run_job(tr("Generating report"), work)
        job.signals.succeeded.connect(self._exported)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))

    def _exported(self, written: list[ExportedReport]) -> None:
        names = ", ".join(os.path.basename(w.path) for w in written)
        self.banner.show_message(
            "success",
            tr("Saved {names} in {folder}.", names=names, folder=os.path.dirname(written[0].path)),
        )

    def selected_report(self) -> ReportRow | None:
        """Report selected in the lower table."""
        index = self.reports_table.currentIndex()
        row = index.data(ROW_ROLE) if index.isValid() else None
        return None if row is None else row["report"]

    def verify_selected(self) -> None:
        """Re-hash the selected file and compare with the recorded hash."""
        report = self.selected_report()
        if report is None:
            return
        with self.context.open_database() as db:
            check = ReportService(db).verify_file(report.id)
        kind = "success" if check.ok else "error"
        self.banner.show_message(kind, f"{os.path.basename(report.file_path)}: {check.reason}.")

    def _open_folder(self) -> None:
        report = self.selected_report()
        if report is not None:
            folder = os.path.dirname(report.file_path)
            QDesktopServices.openUrl(QUrl.fromLocalFile(folder))

    def _report_selected(self, current: QModelIndex, _previous: QModelIndex) -> None:
        has = current.isValid()
        self.verify_button.setEnabled(has)
        self.open_button.setEnabled(has)
