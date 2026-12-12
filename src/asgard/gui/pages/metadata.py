"""Metadata Analysis page (module E)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import QLabel, QPlainTextEdit, QPushButton, QSplitter, QWidget

from asgard.core.progress import CancellationToken
from asgard.core.walker import ScanOptions
from asgard.gui.context import AppContext
from asgard.gui.explain import (
    entry_type_text,
    extension_mismatch,
    human_size,
    permission_line,
    section,
    timestamp_lines,
    yes_no,
)
from asgard.gui.i18n import N_, tr
from asgard.gui.models import ROW_ROLE, Column, RowTableModel, StatusFilterProxy
from asgard.gui.pages.base import Page, make_table
from asgard.gui.theme.tokens import status_style
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker
from asgard.modules.metadata import MetadataReport
from asgard.services.metadata_service import MetadataOutcome, MetadataService
from asgard.storage.database import Database

PLATFORM_NOTE = N_(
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
            "entry_type": entry_type_text(r.entry_type.value),
            "explanation": ("⚠ " if metadata_findings(r) else "") + metadata_summary(r),
            "size": r.size,
            "mime_type": r.mime_type,
            "modified": r.timestamps.get("modified"),
            "permissions": r.permissions,
            "owner": r.owner,
            "report": r,
        }
        for r in reports
    ]


def metadata_summary(r: MetadataReport) -> str:
    """One sentence for the table and the top of the details."""
    if r.read_status.value != "ok":
        return tr("Not fully read: {status}.", status=status_style(r.read_status.value).label)
    kind = entry_type_text(r.entry_type.value)
    if r.entry_type.value != "file":
        return tr("A {kind}.", kind=kind)
    mime = r.mime_type or tr("unknown type")
    return tr("A {mime} file of {size}.", mime=mime, size=human_size(r.size))


def metadata_findings(r: MetadataReport) -> list[str]:
    """Points worth noticing, each with its reason."""
    findings: list[str] = []
    mismatch = extension_mismatch(r.extension, r.mime_type)
    if mismatch:
        findings.append(mismatch)
    created, modified = r.timestamps.get("created"), r.timestamps.get("modified")
    if created and modified and modified < created:
        findings.append(tr(
            "The modified time is earlier than the creation time. This is normal for copied "
            "or extracted files (the copy keeps the old modified time) but can also mean the "
            "time stamps were altered."
        ))  # fmt: skip
    if r.permissions and r.permissions[-2] == "w":
        findings.append(tr("Everyone on this computer may change this file."))
    if r.readonly:
        findings.append(tr("The read-only flag is set: programs are asked not to change it."))
    if r.version_info:
        findings.append(tr(
            "It is a Windows program with version information; see the company and product "
            "names below to check who made it."
        ))  # fmt: skip
    return findings


def describe_report(r: MetadataReport) -> str:
    """Detail text: summary, findings, explained values, then raw values."""
    dash = "–"
    read_status = status_style(r.read_status.value).label + (f" ({r.error})" if r.error else "")
    readonly = dash if r.readonly is None else yes_no(r.readonly)
    lines = [tr("Name: {value}", value=r.name), ""]
    lines += section(tr("Summary"), [metadata_summary(r)])
    lines += section(tr("Worth noting"), ["• " + f for f in metadata_findings(r)])
    lines += section(tr("Time stamps (UTC)"), timestamp_lines(r.timestamps))
    access = [
        permission_line(r.permissions),
        tr("Owner: {value}", value=r.owner or dash),
        tr("Group: {value}", value=r.group or dash),
        tr("Read-only: {value}", value=readonly),
    ]
    lines += section(tr("Access rights"), [line for line in access if line])
    details = [
        tr("Extension: {value}", value=r.extension or dash),
        tr("Type: {value}", value=entry_type_text(r.entry_type.value)),
        tr("Read status: {value}", value=read_status),
        tr("Size: {value}", value=human_size(r.size)),
        tr("MIME type: {value} (detected by {source})", value=r.mime_type or dash,
           source=r.mime_source),
    ]  # fmt: skip
    if r.symlink_target:
        details.append(tr("Symlink target: {value}", value=r.symlink_target))
    lines += section(tr("Details"), details)
    if r.version_info:
        lines += section(
            tr("Version information (PE)"),
            [f"  {k}: {v}" for k, v in sorted(r.version_info.items())],
        )
    if r.hashes:
        lines += section(tr("Hashes"), [f"  {a.value}: {h}" for a, h in r.hashes.items()])
    unavailable = []
    if r.unsupported:
        unavailable.append(tr(
            "{fields}: not provided by this operating system or file system.",
            fields=", ".join(r.unsupported),
        ))  # fmt: skip
    unavailable += [f"  {k}: {v}" for k, v in r.notes.items()]
    lines += section(tr("Not available"), unavailable)
    return "\n".join(lines).rstrip()


class MetadataPage(Page):
    """Analyse metadata of a file or folder."""

    title = "Metadata Analysis"
    clearable = True
    subtitle = "Inspect size, type, hashes, timestamps, permissions and ownership."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        card = Card(tr("Analyse"))
        self.path = PathPicker()
        card.body.addWidget(self.path)
        self.run_button = QPushButton(tr("Analyse"))
        self.run_button.setObjectName("Primary")
        self.run_button.clicked.connect(self.start)
        card.body.addWidget(self.run_button, 0, Qt.AlignmentFlag.AlignRight)
        note = QLabel(tr(PLATFORM_NOTE))
        note.setWordWrap(True)
        note.setObjectName("PageSubtitle")
        card.body.addWidget(note)
        self.layout_.addWidget(card)

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        self.model = RowTableModel(
            [
                Column("rel_path", tr("Path"), "mono"),
                Column("read_status", tr("Status"), "status"),
                Column("entry_type", tr("Type")),
                Column("size", tr("Size"), "number"),
                Column("mime_type", tr("MIME type")),
                Column("modified", tr("Modified (UTC)")),
                Column("permissions", tr("Permissions"), "mono"),
                Column("owner", tr("Owner")),
                Column("explanation", tr("Explanation")),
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
        self.detail.setPlaceholderText(tr("Select a row for full details."))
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
            self.banner.show_message("warning", tr("Choose a file or folder first."))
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
        self.progress.start(tr("Analysing metadata"))
        job = self.context.run_job(tr("Analysing metadata"), work)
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
                "warning", tr("Analysis cancelled; the partial run was recorded.")
            )
        elif errors:
            self.banner.show_message(
                "warning", tr("{count} entries could not be read.", count=errors)
            )
        else:
            self.banner.show_message(
                "success", tr("{count} entries analysed.", count=len(outcome.reports))
            )

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        self.detail.setPlainText(describe_report(row["report"]) if row else "")
