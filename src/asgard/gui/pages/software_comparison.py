"""Software Comparison page (module B): two versions, file diff plus PE diff."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QModelIndex
from PySide6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QWidget,
)

from asgard.core.diff_engine import ChangeItem
from asgard.core.enums import ChangeType
from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.i18n import tr
from asgard.gui.models import ROW_ROLE, Column, RowTableModel, StatusFilterProxy
from asgard.gui.pages.base import Page, make_table
from asgard.gui.pages.file_integrity import CHANGE_ORDER, change_rows, describe_item
from asgard.gui.theme.tokens import status_style
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker, badge_text
from asgard.services.signature_service import signature_checker, signatures_available
from asgard.services.version_service import VersionCompareService, VersionOutcome
from asgard.storage.database import Database


def version_rows(outcome: VersionOutcome) -> list[dict[str, Any]]:
    """Change rows plus the number of PE differences and signature status per path."""
    assert outcome.comparison is not None
    diffs = outcome.comparison.pe_diffs
    new_sigs = outcome.signatures.get("new", {})
    rows = change_rows(outcome.comparison.comparison)
    for row in rows:
        path = row["rel_path"]
        row["pe"] = len(diffs[path]) if path in diffs else None
        row["signature"] = new_sigs.get(path, {}).get("status")
        row["outcome"] = outcome
    return rows


def describe_version_item(item: ChangeItem, outcome: VersionOutcome) -> str:
    """File differences followed by PE and signature details."""
    text = describe_item(item, (tr("Old version"), tr("New version")))
    lines: list[str] = []
    comparison = outcome.comparison
    if comparison is not None:
        old_pe = comparison.old.pe.get(item.rel_path)
        new_pe = comparison.new.pe.get(item.rel_path)
        for label, pe in ((tr("old"), old_pe), (tr("new"), new_pe)):
            if pe is not None:
                version = pe.version_info.get("FileVersion", "–")
                lines.append(
                    "\n"
                    + tr(
                        "PE ({side}): {machine}, {subsystem}, {kind}, file version {version}, "
                        "{sections} sections, signature present: {signed}",
                        side=label,
                        machine=pe.machine,
                        subsystem=pe.subsystem,
                        kind="DLL" if pe.is_dll else "EXE",
                        version=version,
                        sections=len(pe.sections),
                        signed=tr("yes") if pe.has_signature else tr("no"),
                    )
                )
        diffs = comparison.pe_diffs.get(item.rel_path)
        if diffs:
            lines.append("\n" + tr("PE differences:"))
            lines += [f"  {c['field']}: {c['old']!r} -> {c['new']!r}" for c in diffs]
        for side in ("old", "new"):
            err = getattr(comparison, side).pe_errors.get(item.rel_path)
            if err:
                lines.append(
                    "\n" + tr("PE analysis ({side}) failed: {code} {message}",
                               side=tr(side), code=err[0], message=err[1])
                )  # fmt: skip
    lines.append("\n" + tr("Files:") + "\n" + text)
    for side in ("old", "new"):
        sig = outcome.signatures.get(side, {}).get(item.rel_path)
        if sig:
            signer = sig.get("signer_subject") or "–"
            status = status_style(str(sig.get("status"))).label
            lines.append(
                "\n" + tr("Signature ({side}): {status} · signer {signer}",
                           side=tr(side), status=status, signer=signer)
            )  # fmt: skip
            if sig.get("detail"):
                lines.append(f"  {sig['detail']}")
    return "\n".join(lines).lstrip("\n")


class SoftwareComparisonPage(Page):
    """Compare two versions of an application."""

    title = "Software Comparison"
    subtitle = (
        "Compare two versions of an application: added, removed and modified files, "
        "and for EXE/DLL files the PE structure and version resources."
    )

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        card = Card(tr("Versions"))
        row = QHBoxLayout()
        old_form, new_form = QFormLayout(), QFormLayout()
        self.old_path = PathPicker(tr("Folder of the old version"))
        self.old_label = QLineEdit()
        self.old_label.setPlaceholderText(tr("e.g. 1.0"))
        old_form.addRow(tr("Old version"), self.old_path)
        old_form.addRow(tr("Label"), self.old_label)
        self.new_path = PathPicker(tr("Folder of the new version"))
        self.new_label = QLineEdit()
        self.new_label.setPlaceholderText(tr("e.g. 1.1"))
        new_form.addRow(tr("New version"), self.new_path)
        new_form.addRow(tr("Label"), self.new_label)
        row.addLayout(old_form, 1)
        row.addSpacing(16)
        row.addLayout(new_form, 1)
        card.body.addLayout(row)
        actions = QHBoxLayout()
        self.check_signatures = QCheckBox(tr("Check Authenticode signatures of EXE/DLL files"))
        available, reason = signatures_available()
        self.check_signatures.setChecked(available)
        self.check_signatures.setEnabled(available)
        if not available:
            self.check_signatures.setToolTip(reason)
            self.check_signatures.setText(self.check_signatures.text() + " " + tr("(unavailable)"))
        actions.addWidget(self.check_signatures)
        actions.addStretch(1)
        self.compare_button = QPushButton(tr("Compare versions"))
        self.compare_button.setObjectName("Primary")
        self.compare_button.clicked.connect(self.start)
        actions.addWidget(self.compare_button)
        card.body.addLayout(actions)
        self.layout_.addWidget(card)

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        results = Card()
        filters = QHBoxLayout()
        self.filter_buttons: dict[ChangeType, QPushButton] = {}
        for change in CHANGE_ORDER:
            button = QPushButton(badge_text(change.value))
            button.setObjectName("Filter")
            button.setStyleSheet(f"color: {status_style(change.value).color};")
            button.setCheckable(True)
            button.setChecked(change is not ChangeType.UNCHANGED)
            button.toggled.connect(self._apply_filter)
            self.filter_buttons[change] = button
            filters.addWidget(button)
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("Filter by path"))
        self.proxy = StatusFilterProxy("change_type")
        self.search.textChanged.connect(self.proxy.set_text)
        filters.addWidget(self.search, 1)
        results.body.addLayout(filters)

        self.model = RowTableModel(
            [
                Column("rel_path", tr("Path"), "mono"),
                Column("change_type", tr("Result"), "status"),
                Column("old_size", tr("Size before"), "number"),
                Column("new_size", tr("Size after"), "number"),
                Column("pe", tr("PE changes"), "number"),
                Column("signature", tr("Signature (new)")),
            ]
        )
        self.proxy.setSourceModel(self.model)
        self.table = make_table()
        self.table.setModel(self.proxy)
        self.table.setColumnWidth(0, 320)
        self.table.setColumnWidth(1, 150)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Mono")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText(tr("Select a row to see file and PE differences."))
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        results.body.addWidget(splitter, 1)
        self.layout_.addWidget(results, 1)
        self._apply_filter()

        self.context.job_started.connect(lambda _t: self.compare_button.setEnabled(False))
        self.context.job_finished.connect(lambda: self.compare_button.setEnabled(True))

    def start(self) -> None:
        """Validate the form and start the comparison job."""
        old, new = self.old_path.path, self.new_path.path
        if not old or not new:
            self.banner.show_message("warning", tr("Choose both the old and the new version."))
            return
        settings = self.context.settings
        scan = settings.scan_options()
        checker = signature_checker() if self.check_signatures.isChecked() else None
        old_label, new_label = self.old_label.text(), self.new_label.text()

        def work(db: Database, cancel: CancellationToken, progress: Any) -> VersionOutcome:
            # Content-only comparison: two installs never share timestamps or owners.
            service = VersionCompareService(db, scan_options=scan, signature_checker=checker)
            return service.compare(
                old, new, old_label=old_label, new_label=new_label,
                cancel=cancel, progress=progress,
            )  # fmt: skip

        self.banner.hide()
        self.progress.start(tr("Comparing versions"))
        job = self.context.run_job(tr("Comparing versions"), work)
        job.signals.progress.connect(self.progress.update_progress)
        job.signals.succeeded.connect(self.show_outcome)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))
        job.signals.finished.connect(self.progress.stop)

    def show_outcome(self, outcome: VersionOutcome) -> None:
        """Show the comparison result."""
        if outcome.comparison is None or outcome.run is None:
            self.banner.show_message("warning", tr("Comparison cancelled; partial runs recorded."))
            return
        self.model.set_rows(version_rows(outcome))
        counts = outcome.comparison.comparison.counts
        for change, button in self.filter_buttons.items():
            button.setText(f"{badge_text(change.value)}  {counts.get(change, 0)}")
        summary = outcome.comparison.summary()
        text = tr(
            "{added} added, {deleted} deleted, {modified} modified; "
            "{pe} PE files with structural changes.",
            added=counts.get(ChangeType.ADDED, 0),
            deleted=counts.get(ChangeType.DELETED, 0),
            modified=counts.get(ChangeType.MODIFIED, 0),
            pe=summary["pe_modified"],
        )
        problems = counts.get(ChangeType.ERROR, 0) + summary["pe_errors"]
        kind = "warning" if problems else "info"
        if problems:
            text += " " + tr("{count} entries could not be read or parsed.", count=problems)
        self.banner.show_message(kind, text)

    def _apply_filter(self) -> None:
        allowed = {c.value for c, b in self.filter_buttons.items() if b.isChecked()}
        self.proxy.set_allowed(allowed)

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        if row is None:
            self.detail.setPlainText("")
            return
        self.detail.setPlainText(describe_version_item(row["item"], row["outcome"]))
