"""Risk Assessment page (module G): every check at once, one level per file."""

from __future__ import annotations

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
    QWidget,
)

from asgard.core.enums import RiskLevel
from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.explain import risk_factor, risk_meaning, risk_weight, section
from asgard.gui.i18n import N_, tr
from asgard.gui.models import ROW_ROLE, Column, RowTableModel, StatusFilterProxy
from asgard.gui.pages.base import Page, make_table
from asgard.gui.pages.signature import revocation_box
from asgard.gui.theme.tokens import status_style
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker, badge_text
from asgard.services.risk_service import RiskItem, RiskOutcome, RiskService
from asgard.services.yara_service import yara_available
from asgard.storage.database import Database
from asgard.storage.repositories import BaselineRepository

LEVEL_ORDER = (RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.UNKNOWN, RiskLevel.LOW)

LIMITS_NOTE = N_(
    "Signatures of programs are always checked; rules and a baseline add more. High: one strong "
    "warning sign or two warnings. Medium: one warning or two hints. Low: nothing remarkable "
    "found, which is not proof that a file is safe."
)


def risk_rows(items: list[RiskItem]) -> list[dict[str, Any]]:
    """Table rows, highest level first."""
    order = {level: n for n, level in enumerate(LEVEL_ORDER)}
    rows = [
        {
            "rel_path": i.rel_path,
            "level": i.assessment.level.value,
            "reasons": " ".join(
                risk_factor(f.code) for f in i.assessment.factors if f.weight.value != "none"
            )
            or None,
            "item": i,
        }
        for i in items
    ]
    return sorted(rows, key=lambda r: (order[RiskLevel(r["level"])], r["rel_path"]))


def describe_risk(item: RiskItem) -> str:
    """Detail text for one file."""
    level = item.assessment.level.value
    lines = [
        tr("File: {value}", value=item.rel_path),
        tr("Risk level: {value}", value=badge_text(level)),
        "",
        *section(tr("What it means"), [risk_meaning(level)]),
    ]
    reasons = []
    for f in item.assessment.factors:
        reasons.append(f"• {risk_factor(f.code)} ({risk_weight(f.weight.value)})")
        if f.detail:
            reasons.append(f"  {f.detail}")
    lines += section(
        tr("Why"), reasons or [tr("None of the selected checks applies to this file.")]
    )
    if item.signature is not None:
        r = item.signature
        technical = [
            tr("Signer: {value}", value=r.signer_subject or "–"),
            tr("Issuer: {value}", value=r.issuer or "–"),
        ]
        if r.detail:
            technical.append(tr("Detail: {value}", value=r.detail))
        lines += section(tr("Technical details"), technical)
    return "\n".join(lines).rstrip()


class RiskPage(Page):
    """Run signature, YARA and change checks together."""

    title = "Risk Assessment"
    clearable = True
    subtitle = "One level per file (low, medium, high) from signature, YARA and change results."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        card = Card(tr("Assess files"))
        form = QFormLayout()
        self.path = PathPicker(tr("File or folder to assess"))
        self.rules = PathPicker(
            tr("Optional: rule file (.yar/.yara) or folder of rules"), read_only_hint=False
        )
        self.baseline_combo = QComboBox()
        form.addRow(tr("Location"), self.path)
        form.addRow(tr("YARA rules"), self.rules)
        form.addRow(tr("Compare with"), self.baseline_combo)
        card.body.addLayout(form)
        yara_ok, yara_reason = yara_available()
        if not yara_ok:
            self.rules.setEnabled(False)
            self.rules.setToolTip(yara_reason)
        self.revocation = revocation_box()
        card.body.addWidget(self.revocation)
        note = QLabel(tr(LIMITS_NOTE))
        note.setWordWrap(True)
        note.setObjectName("PageSubtitle")
        card.body.addWidget(note)
        self.run_button = QPushButton(tr("Assess"))
        self.run_button.setObjectName("Primary")
        self.run_button.clicked.connect(self.start)
        card.body.addWidget(self.run_button, 0, Qt.AlignmentFlag.AlignRight)
        self.layout_.addWidget(card)

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        filters = QHBoxLayout()
        self.filter_buttons: dict[RiskLevel, QPushButton] = {}
        for level in LEVEL_ORDER:
            button = QPushButton(badge_text(level.value))
            button.setObjectName("Filter")
            button.setStyleSheet(f"color: {status_style(level.value).color};")
            button.setCheckable(True)
            button.setChecked(True)
            button.toggled.connect(self._apply_filter)
            self.filter_buttons[level] = button
            filters.addWidget(button)
        self.search = QLineEdit()
        self.search.setPlaceholderText(tr("Filter by path"))
        filters.addWidget(self.search, 1)
        self.layout_.addLayout(filters)

        self.model = RowTableModel(
            [
                Column("rel_path", tr("File"), "mono"),
                Column("level", tr("Risk"), "status"),
                Column("reasons", tr("Reasons")),
            ]
        )
        self.proxy = StatusFilterProxy("level")
        self.proxy.setSourceModel(self.model)
        self.search.textChanged.connect(self.proxy.set_text)
        self.table = make_table()
        self.table.setModel(self.proxy)
        self.table.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.table.setColumnWidth(0, 280)
        self.table.setColumnWidth(1, 120)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Mono")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText(tr("Select a file to see why it got its level."))
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        self.layout_.addWidget(splitter, 1)

        self.context.job_started.connect(lambda _t: self.run_button.setEnabled(False))
        self.context.job_finished.connect(lambda: self.run_button.setEnabled(True))

    def refresh(self) -> None:
        """Reload the baseline list, keeping the selection."""
        current = self.baseline_combo.currentData()
        with self.context.open_database() as db:
            baselines = BaselineRepository(db).list()
        self.baseline_combo.clear()
        self.baseline_combo.addItem(tr("No comparison"), None)
        for b in baselines:
            label = f"{b.name} · {b.root_path} · {b.created_at[:19].replace('T', ' ')} UTC"
            self.baseline_combo.addItem(label, b.run_id)
        index = self.baseline_combo.findData(current) if current is not None else 0
        self.baseline_combo.setCurrentIndex(max(0, index))

    def clear_results(self) -> None:
        """Also reset the filter counters."""
        super().clear_results()
        for level, button in self.filter_buttons.items():
            button.setText(badge_text(level.value))

    def _apply_filter(self) -> None:
        self.proxy.set_allowed({v.value for v, b in self.filter_buttons.items() if b.isChecked()})

    def start(self) -> None:
        """Start the assessment."""
        target = self.path.path
        if not target:
            self.banner.show_message("warning", tr("Choose a file or folder first."))
            return
        settings = self.context.settings
        rules = self.rules.path if self.rules.isEnabled() else ""
        baseline = self.baseline_combo.currentData()
        online = self.revocation.isChecked()

        def work(db: Database, cancel: CancellationToken, progress: Any) -> RiskOutcome:
            service = RiskService(
                db,
                scan_options=settings.scan_options(),
                compare_options=settings.compare_options(),
            )
            return service.assess(
                target,
                rules_path=rules or None,
                baseline_run_id=baseline,
                check_revocation=online,
                cancel=cancel,
                progress=progress,
            )

        self.banner.hide()
        self.progress.start(tr("Assessing files"))
        job = self.context.run_job(tr("Assessing files"), work)
        job.signals.progress.connect(self.progress.update_progress)
        job.signals.succeeded.connect(self.show_outcome)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))
        job.signals.finished.connect(self.progress.stop)

    def show_outcome(self, outcome: RiskOutcome) -> None:
        """Show results and a summary line."""
        if outcome.run.status.value == "cancelled":
            self.clear_results()
            self.banner.show_message("warning", tr("Assessment cancelled; no results to show."))
            return
        self.model.set_rows(risk_rows(outcome.items))
        levels: dict[str, int] = outcome.run.summary.get("levels", {})
        for level, button in self.filter_buttons.items():
            button.setText(f"{badge_text(level.value)}  {levels.get(level.value, 0)}")
        if not outcome.items:
            self.banner.show_message("info", tr("No files were found."))
            return
        text = tr(
            "{count} files: {high} high, {medium} medium, {low} low, {unknown} unknown.",
            count=len(outcome.items),
            **{level.value: levels.get(level.value, 0) for level in RiskLevel},
        )
        if outcome.deleted:
            text += " " + tr(
                "{count} entries of the baseline are missing: {names}",
                count=len(outcome.deleted),
                names=", ".join(outcome.deleted[:5]) + ("…" if len(outcome.deleted) > 5 else ""),
            )
        worrying = levels.get("high") or levels.get("medium") or outcome.deleted
        self.banner.show_message("warning" if worrying else "info", text)

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        self.detail.setPlainText(describe_risk(row["item"]) if row else "")
