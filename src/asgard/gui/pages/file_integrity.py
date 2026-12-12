"""File Integrity page: create baselines and compare folders against them."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from asgard.core.diff_engine import ChangeItem, ComparisonResult
from asgard.core.enums import ChangeType, RunStatus
from asgard.core.progress import CancellationToken, ProgressEvent
from asgard.gui.context import AppContext
from asgard.gui.explain import (
    change_lines,
    change_meaning,
    change_summary,
    entry_type_text,
    field_name,
    human_size,
    mode_text,
    ns_to_text,
    section,
)
from asgard.gui.i18n import tr
from asgard.gui.models import ROW_ROLE, Column, RowTableModel, StatusFilterProxy
from asgard.gui.pages.base import Page, make_table
from asgard.gui.theme.tokens import status_style
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker, StatusBadge, badge_text
from asgard.services.integrity_service import BaselineOutcome, CompareOutcome, IntegrityService
from asgard.storage.database import Database
from asgard.storage.repositories import BaselineRepository

CHANGE_ORDER = (
    ChangeType.ADDED,
    ChangeType.MODIFIED,
    ChangeType.DELETED,
    ChangeType.METADATA_CHANGED,
    ChangeType.ERROR,
    ChangeType.UNCHANGED,
)


def _size(item: ChangeItem, which: str) -> int | None:
    record = item.old if which == "old" else item.new
    return None if record is None or record.metadata is None else record.metadata.size


def change_rows(result: ComparisonResult) -> list[dict[str, Any]]:
    """Table rows for a comparison result."""
    return [
        {
            "rel_path": i.rel_path,
            "change_type": i.change_type.value,
            "old_size": _size(i, "old"),
            "new_size": _size(i, "new"),
            "fields": ", ".join(field_name(n) for n in i.changed_field_names) or "–",
            "explanation": change_summary(i),
            "item": i,
        }
        for i in result.items
    ]


def describe_item(item: ChangeItem, sides: tuple[str, str] | None = None) -> str:
    """Detail text for the side panel: summary, what changed, meaning, technical record.

    ``sides`` names the old and new side (default: Baseline / Current).
    """
    old_side, new_side = sides or (tr("Baseline"), tr("Current"))
    lines = [
        tr("Path: {path}", path=item.rel_path),
        tr("Result: {result}", result=badge_text(item.change_type.value)),
        "",
    ]
    lines += section(tr("Summary"), [change_summary(item)])
    lines += section(tr("What changed"), ["• " + line for line in change_lines(item)])
    lines += section(tr("What it means"), [change_meaning(item)])
    if item.skipped_fields:
        lines += section(
            tr("Not compared"),
            [
                tr(
                    "{fields}: not available on one side (for example a scan made on "
                    "another operating system), so not compared.",
                    fields=", ".join(field_name(f) for f in item.skipped_fields),
                )
            ],
        )
    technical: list[str] = []
    for label, record in ((old_side, item.old), (new_side, item.new)):
        if record is None:
            technical += [tr("{side}: not present", side=label), ""]
            continue
        technical.append(
            tr(
                "{side}: {kind}, read status {status}",
                side=label,
                kind=entry_type_text(record.entry_type.value),
                status=status_style(record.read_status.value).label,
            )
        )
        if record.metadata is not None:
            meta = record.metadata
            technical.append("  " + tr("size: {size}", size=human_size(meta.size)))
            technical.append("  " + tr("modified: {time}", time=ns_to_text(meta.mtime_ns)))
            if meta.mode is not None:
                technical.append("  " + tr("permissions: {value}", value=mode_text(meta.mode)))
        for algo, digest in record.hashes.items():
            technical.append(f"  {algo.value}: {digest}")
        if record.error_code:
            technical.append(
                "  " + tr("error: {code} {message}", code=record.error_code,
                          message=record.error_message or "")
            )  # fmt: skip
        technical.append("")
    lines += section(tr("Technical details"), technical)
    return "\n".join(lines).rstrip()


class FileIntegrityPage(Page):
    """Module A user interface."""

    title = "File Integrity"
    clearable = True
    subtitle = (
        "Record a baseline of a folder, then compare it later to find added, modified, "
        "deleted and metadata-changed files. Files are only read, never modified."
    )

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        top = QHBoxLayout()
        top.setSpacing(12)
        top.addWidget(self._build_baseline_card(), 1)
        top.addWidget(self._build_compare_card(), 1)
        self.layout_.addLayout(top)

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        self.layout_.addWidget(self._build_results(), 1)
        self.context.job_started.connect(lambda _t: self._set_busy(True))
        self.context.job_finished.connect(lambda: self._set_busy(False))

    # ------------------------------------------------------------------ build

    def _build_baseline_card(self) -> Card:
        card = Card(tr("Create baseline"))
        form = QFormLayout()
        self.baseline_path = PathPicker(tr("Folder or file to record"))
        self.baseline_name = QLineEdit()
        self.baseline_name.setPlaceholderText(tr("e.g. before-update"))
        form.addRow(tr("Location"), self.baseline_path)
        form.addRow(tr("Name"), self.baseline_name)
        card.body.addLayout(form)
        self.create_button = QPushButton(tr("Create baseline"))
        self.create_button.setObjectName("Primary")
        self.create_button.clicked.connect(self.start_baseline)
        card.body.addWidget(self.create_button, 0, Qt.AlignmentFlag.AlignRight)
        return card

    def _build_compare_card(self) -> Card:
        card = Card(tr("Compare with baseline"))
        form = QFormLayout()
        self.baseline_combo = QComboBox()
        self.compare_path = PathPicker(tr("Leave empty to rescan the baseline location"))
        form.addRow(tr("Baseline"), self.baseline_combo)
        form.addRow(tr("Location"), self.compare_path)
        card.body.addLayout(form)
        self.compare_button = QPushButton(tr("Compare"))
        self.compare_button.setObjectName("Primary")
        self.compare_button.clicked.connect(self.start_compare)
        card.body.addWidget(self.compare_button, 0, Qt.AlignmentFlag.AlignRight)
        return card

    def _build_results(self) -> QWidget:
        card = Card()
        header = QHBoxLayout()
        title = QLabel(tr("Results"))
        title.setObjectName("SectionTitle")
        self.run_badge = StatusBadge()
        self.run_label = QLabel()
        self.run_label.setObjectName("PageSubtitle")
        header.addWidget(title)
        header.addWidget(self.run_badge)
        header.addWidget(self.run_label, 1)
        card.body.addLayout(header)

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
        card.body.addLayout(filters)

        self.model = RowTableModel(
            [
                Column("rel_path", tr("Path"), "mono"),
                Column("change_type", tr("Result"), "status"),
                Column("old_size", tr("Size before"), "number"),
                Column("new_size", tr("Size after"), "number"),
                Column("fields", tr("Changed")),
                Column("explanation", tr("Explanation")),
            ]
        )
        self.proxy.setSourceModel(self.model)
        self.table = make_table()
        self.table.setModel(self.proxy)
        self.table.setColumnWidth(0, 320)
        self.table.setColumnWidth(1, 160)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)

        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Mono")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText(tr("Select a row to see hashes and differences."))

        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        wrapper = QVBoxLayout()
        wrapper.addWidget(splitter)
        card.body.addLayout(wrapper, 1)
        self._apply_filter()
        return card

    # ------------------------------------------------------------- behaviour

    def refresh(self) -> None:
        """Reload the baseline list."""
        current = self.baseline_combo.currentData()
        self.baseline_combo.clear()
        with self.context.open_database() as db:
            baselines = BaselineRepository(db).list()
        for b in baselines:
            label = f"{b.name} · {b.root_path} · {b.created_at[:19].replace('T', ' ')} UTC"
            self.baseline_combo.addItem(label, b.run_id)
        if current is not None:
            index = self.baseline_combo.findData(current)
            if index >= 0:
                self.baseline_combo.setCurrentIndex(index)
        self._set_busy(self.context.busy)

    def _set_busy(self, busy: bool) -> None:
        self.create_button.setEnabled(not busy)
        self.compare_button.setEnabled(not busy and self.baseline_combo.count() > 0)

    def clear_results(self) -> None:
        """Also reset the filter counters."""
        super().clear_results()
        for change, button in self.filter_buttons.items():
            button.setText(badge_text(change.value))
        self.run_label.clear()

    def _apply_filter(self) -> None:
        allowed = {c.value for c, b in self.filter_buttons.items() if b.isChecked()}
        self.proxy.set_allowed(allowed)

    def _service(self, db: Database) -> IntegrityService:
        s = self.context.settings
        return IntegrityService(db, scan_options=s.scan_options(),
                                compare_options=s.compare_options())  # fmt: skip

    def _run(
        self,
        title: str,
        function: Callable[[Database, CancellationToken, Callable[[ProgressEvent], None]], Any],
        on_success: Callable[[Any], None],
    ) -> None:
        self.banner.hide()
        self.progress.start(title)
        job = self.context.run_job(title, function)
        job.signals.progress.connect(self.progress.update_progress)
        job.signals.succeeded.connect(on_success)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))
        job.signals.finished.connect(self.progress.stop)

    def start_baseline(self) -> None:
        """Validate the form and start a baseline job."""
        path, name = self.baseline_path.path, self.baseline_name.text().strip()
        if not path or not name:
            self.banner.show_message("warning", tr("Choose a location and enter a baseline name."))
            return

        def work(db: Database, cancel: CancellationToken, progress: Any) -> BaselineOutcome:
            return self._service(db).create_baseline(path, name, cancel=cancel, progress=progress)

        self._run(tr("Creating baseline '{name}'", name=name), work, self._baseline_done)

    def _baseline_done(self, outcome: BaselineOutcome) -> None:
        status = outcome.run.status
        summary = outcome.run.summary
        if status is RunStatus.CANCELLED:
            self.banner.show_message(
                "warning",
                tr(
                    "Baseline cancelled. The partial scan was recorded and sealed but cannot be "
                    "used as a baseline."
                ),
            )
        elif status is RunStatus.COMPLETED_WITH_ERRORS:
            self.banner.show_message(
                "warning",
                tr(
                    "Baseline saved, but {count} entries could not be read. "
                    "They are stored as errors and will be reported as such when comparing.",
                    count=summary.get("errors", 0),
                ),
            )
        else:
            self.banner.show_message(
                "success",
                tr(
                    "Baseline saved: {files} files, {folders} folders.",
                    files=summary.get("files", 0),
                    folders=summary.get("directories", 0),
                ),
            )
        self.refresh()
        if outcome.baseline_id is not None:
            index = self.baseline_combo.findData(outcome.run.run_id)
            if index >= 0:
                self.baseline_combo.setCurrentIndex(index)

    def start_compare(self) -> None:
        """Start comparing the selected baseline."""
        baseline_run_id = self.baseline_combo.currentData()
        if baseline_run_id is None:
            self.banner.show_message("warning", tr("Create a baseline first."))
            return
        root = self.compare_path.path or None

        def work(db: Database, cancel: CancellationToken, progress: Any) -> CompareOutcome:
            return self._service(db).compare_with_baseline(
                baseline_run_id, root, cancel=cancel, progress=progress
            )

        self._run(tr("Comparing with baseline"), work, self.show_comparison)

    def show_comparison(self, outcome: CompareOutcome) -> None:
        """Display a comparison outcome."""
        self.run_badge.set_status(outcome.run.status.value)
        self.run_label.setText(tr("run {id}", id=outcome.run.run_id))
        if outcome.comparison is None:
            self.model.set_rows([])
            self.banner.show_message("warning", tr("Comparison cancelled; no results to show."))
            return
        self.model.set_rows(change_rows(outcome.comparison))
        for change, button in self.filter_buttons.items():
            button.setText(f"{badge_text(change.value)}  {outcome.counts.get(change, 0)}")
        errors = outcome.counts.get(ChangeType.ERROR, 0)
        if errors:
            self.banner.show_message(
                "warning",
                tr(
                    "{count} entries could not be compared (unreadable or not listable). "
                    "They are shown as Error, not as unchanged.",
                    count=errors,
                ),
            )
        elif outcome.comparison.has_differences:
            self.banner.show_message("info", tr("Differences found. Select a row for details."))
        else:
            self.banner.show_message("success", tr("No differences from the baseline."))

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        if row is None:
            source = self.proxy.mapToSource(current)
            row = self.model.data(source, ROW_ROLE) if source.isValid() else None
        self.detail.setPlainText(describe_item(row["item"]) if row else "")


def summary_text(summary: dict[str, Any] | None) -> str:
    """Compact JSON for tooltips."""
    return json.dumps(summary or {}, indent=2, ensure_ascii=False)
