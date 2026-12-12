"""Metadata Analysis page (module E)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import QLabel, QPlainTextEdit, QPushButton, QSplitter, QWidget

from asgard.core.progress import CancellationToken
from asgard.core.walker import ScanOptions
from asgard.gui.context import AppContext
from asgard.gui.models import ROW_ROLE, Column, RowTableModel, StatusFilterProxy
from asgard.gui.pages.base import Page, make_table
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker
from asgard.modules.metadata import MetadataReport
from asgard.services.metadata_service import MetadataOutcome, MetadataService
from asgard.storage.database import Database

PLATFORM_NOTE = (
    "File-system metadata differs between Windows and Linux. Unsupported values are shown as "
    "'–' and listed under 'Not available'. Access times are unreliable on both systems, and "
    "on Linux 'changed' is the inode change time, not the creation time."
)


def report_rows(reports: list[MetadataReport]) -> list[dict[str, Any]]:
    """Table rows for metadata reports."""
    return [
        {
            "rel_path": r.rel_path,
            "read_status": r.read_status.value,
            "entry_type": r.entry_type.value,
            "size": r.size,
            "mime_type": r.mime_type,
            "modified": r.timestamps.get("modified"),
            "permissions": r.permissions,
            "owner": r.owner,
            "report": r,
        }
        for r in reports
    ]


def describe_report(r: MetadataReport) -> str:
    """Detail text for one report."""
    lines = [
        f"Name: {r.name}",
        f"Extension: {r.extension or '–'}",
        f"Type: {r.entry_type.value}",
        f"Read status: {r.read_status.value}" + (f" ({r.error})" if r.error else ""),
        f"Size: {r.size if r.size is not None else '–'} bytes",
        f"MIME type: {r.mime_type or '–'} (detected by {r.mime_source})",
        "",
        "Timestamps (UTC):",
    ]
    lines += [f"  {k}: {v or '–'}" for k, v in r.timestamps.items()]
    lines += [
        "",
        f"Permissions: {r.permissions or '–'}",
        f"Owner: {r.owner or '–'}",
        f"Group: {r.group or '–'}",
        f"Read-only: {'–' if r.readonly is None else ('yes' if r.readonly else 'no')}",
    ]
    if r.symlink_target:
        lines.append(f"Symlink target: {r.symlink_target}")
    if r.version_info:
        lines += ["", "Version information (PE):"]
        lines += [f"  {k}: {v}" for k, v in sorted(r.version_info.items())]
    if r.hashes:
        lines += ["", "Hashes:"] + [f"  {a.value}: {h}" for a, h in r.hashes.items()]
    if r.unsupported:
        lines += ["", "Not available on this platform: " + ", ".join(r.unsupported)]
    if r.notes:
        lines += ["", "Notes:"] + [f"  {k}: {v}" for k, v in r.notes.items()]
    return "\n".join(lines)


class MetadataPage(Page):
    """Analyse metadata of a file or folder."""

    title = "Metadata Analysis"
    subtitle = "Inspect size, type, hashes, timestamps, permissions and ownership."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        card = Card("Analyse")
        self.path = PathPicker()
        card.body.addWidget(self.path)
        self.run_button = QPushButton("Analyse")
        self.run_button.setObjectName("Primary")
        self.run_button.clicked.connect(self.start)
        card.body.addWidget(self.run_button, 0, Qt.AlignmentFlag.AlignRight)
        note = QLabel(PLATFORM_NOTE)
        note.setWordWrap(True)
        note.setObjectName("PageSubtitle")
        card.body.addWidget(note)
        self.layout_.addWidget(card)

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        self.model = RowTableModel(
            [
                Column("rel_path", "Path", "mono"),
                Column("read_status", "Status", "status"),
                Column("entry_type", "Type"),
                Column("size", "Size", "number"),
                Column("mime_type", "MIME type"),
                Column("modified", "Modified (UTC)"),
                Column("permissions", "Permissions", "mono"),
                Column("owner", "Owner"),
            ]
        )
        self.proxy = StatusFilterProxy("read_status")
        self.proxy.setSourceModel(self.model)
        self.table = make_table()
        self.table.setModel(self.proxy)
        self.table.setColumnWidth(0, 280)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Mono")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText("Select a row for full details.")
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        self.layout_.addWidget(splitter, 1)

        self.context.job_started.connect(lambda _t: self.run_button.setEnabled(False))
        self.context.job_finished.connect(lambda: self.run_button.setEnabled(True))

    def start(self) -> None:
        """Start the metadata analysis."""
        target = self.path.path
        if not target:
            self.banner.show_message("warning", "Choose a file or folder first.")
            return
        options = self.context.settings.scan_options()

        def work(db: Database, cancel: CancellationToken, progress: Any) -> MetadataOutcome:
            opts = ScanOptions(
                options.algorithms, options.symlink_policy, options.exclude_patterns
            )
            return MetadataService(db, options=opts).analyze(
                target, cancel=cancel, progress=progress
            )

        self.banner.hide()
        self.progress.start("Analysing metadata")
        job = self.context.run_job("Analysing metadata", work)
        job.signals.progress.connect(self.progress.update_progress)
        job.signals.succeeded.connect(self.show_outcome)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))
        job.signals.finished.connect(self.progress.stop)

    def show_outcome(self, outcome: MetadataOutcome) -> None:
        """Display reports of a finished analysis."""
        self.model.set_rows(report_rows(outcome.reports))
        errors = outcome.run.summary.get("errors", 0)
        if outcome.run.summary.get("cancelled"):
            self.banner.show_message(
                "warning", "Analysis cancelled; the partial run was recorded."
            )
        elif errors:
            self.banner.show_message("warning", f"{errors} entries could not be read.")
        else:
            self.banner.show_message("success", f"{len(outcome.reports)} entries analysed.")

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        self.detail.setPlainText(describe_report(row["report"]) if row else "")
