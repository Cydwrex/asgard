"""Dashboard: welcome band with shortcuts, totals, latest results and module tiles."""

from __future__ import annotations

from typing import Any

from PySide6.QtCharts import (
    QBarCategoryAxis,
    QBarSet,
    QChart,
    QChartView,
    QHorizontalStackedBarSeries,
    QValueAxis,
)
from PySide6.QtCore import QMargins, Qt, Signal
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from asgard.core.enums import RunStatus, RunType
from asgard.gui.context import AppContext
from asgard.gui.i18n import N_, tr
from asgard.gui.icons import logo_pixmap
from asgard.gui.models import Column, RowTableModel
from asgard.gui.pages.base import Page, make_table
from asgard.gui.pages.history import run_rows
from asgard.gui.theme.tokens import COLORS, status_style
from asgard.gui.widgets import Card, EmptyState, StatCard
from asgard.services.yara_service import yara_available
from asgard.storage.audit import AuditLog
from asgard.storage.repositories import BaselineRepository, RunRepository

CHART_ORDER = ("added", "modified", "deleted", "metadata_changed", "error")


MODULE_TILES = (
    ("A", N_("File Integrity"), N_("Hash a folder, save a baseline, find what changed."),
     "File Integrity"),
    ("B", N_("Software Comparison"), N_("Compare two versions of a program file by file."),
     "Software Comparison"),
    ("C", N_("Evidence Analysis"), N_("Register evidence with hashes and a custody log."),
     "Evidence Analysis"),
    ("D", N_("Digital Signature"), N_("Check Authenticode signatures of Windows programs."),
     "Digital Signature"),
    ("E", N_("Metadata Analysis"), N_("Read file types, timestamps and embedded details."),
     "Metadata Analysis"),
    ("F", N_("YARA Scanner"), N_("Match files against YARA rules (optional)."),
     "YARA Scanner"),
    ("G", N_("Risk Assessment"), N_("One risk level per file: low, medium or high."),
     "Risk Assessment"),
    ("H", N_("Folder Monitoring"), N_("Watch folders and be told when files change."),
     "Folder Monitoring"),
)  # fmt: skip
"""Letter, title, one-line description and target page of each module tile."""

QUICK_ACTIONS = (
    (N_("New integrity scan"), "File Integrity"),
    (N_("Add evidence"), "Evidence Analysis"),
    (N_("Check a signature"), "Digital Signature"),
    (N_("Create a report"), "Reports"),
)


class ModuleTile(QPushButton):
    """Clickable card that opens a module page."""

    def __init__(self, letter: str, title: str, text: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ModuleTile")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(112)
        row = QHBoxLayout(self)
        row.setContentsMargins(14, 10, 14, 10)
        row.setSpacing(12)
        badge = QLabel(letter)
        badge.setObjectName("TileLetter")
        badge.setFixedSize(32, 32)
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        words = QVBoxLayout()
        words.setSpacing(2)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("TileTitle")
        self.title_label.setWordWrap(True)
        self.text_label = QLabel(text)
        self.text_label.setObjectName("TileText")
        self.text_label.setWordWrap(True)
        words.addWidget(self.title_label)
        words.addWidget(self.text_label)
        for label in (badge, self.title_label, self.text_label):
            label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        row.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
        row.addLayout(words, 1)


class DashboardPage(Page):
    """Overview: welcome band with shortcuts, totals, latest results and modules."""

    title = "Dashboard"
    subtitle = "Overview of recorded analyses. Results are technical observations, not proof."

    navigate = Signal(str)  # stable page name

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        content = QWidget()
        content.setObjectName("Page")
        body = QVBoxLayout(content)
        body.setContentsMargins(0, 0, 4, 0)
        body.setSpacing(14)
        scroll.setWidget(content)
        self.layout_.addWidget(scroll, 1)

        body.addWidget(self._build_hero())

        stats = QGridLayout()
        stats.setSpacing(12)
        self.total_runs = StatCard(tr("Analyses recorded"))
        self.baselines = StatCard(tr("Baselines"))
        self.with_errors = StatCard(tr("Runs with unreadable entries"))
        self.last_check = StatCard(tr("Last integrity check"))
        for i, card in enumerate((self.total_runs, self.baselines, self.with_errors,
                                  self.last_check)):  # fmt: skip
            stats.addWidget(card, 0, i)
        body.addLayout(stats)

        modules = Card(tr("Modules"))
        grid = QGridLayout()
        grid.setSpacing(10)
        yara_ok, _reason = yara_available()
        self.tiles: dict[str, ModuleTile] = {}
        for i, (letter, name, text, page) in enumerate(MODULE_TILES):
            description = tr(text)
            if page == "YARA Scanner" and not yara_ok:
                description += " " + tr("Not installed on this computer.")
            tile = ModuleTile(letter, tr(name), description)
            tile.clicked.connect(lambda _checked=False, p=page: self.navigate.emit(p))
            self.tiles[page] = tile
            grid.addWidget(tile, i // 4, i % 4)
        modules.body.addLayout(grid)
        body.addWidget(modules)

        row = QHBoxLayout()
        row.setSpacing(12)
        self.chart_card = Card(tr("Latest comparison"))
        self.chart = QChart()
        self.chart.setBackgroundBrush(QColor(COLORS["bg.surface"]))
        self.chart.setBackgroundRoundness(0)
        self.chart.setMargins(QMargins(0, 0, 0, 0))
        self.chart.legend().hide()
        self.chart.setTitleBrush(QColor(COLORS["text.primary"]))
        self.chart_view = QChartView(self.chart)
        self.chart_view.setBackgroundBrush(QColor(COLORS["bg.surface"]))
        self.chart_view.setFrameShape(QFrame.Shape.NoFrame)
        self.chart_view.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.chart_view.setMinimumHeight(200)
        self.chart_empty = EmptyState(tr("No comparison yet. Run one on the File Integrity page."))
        self.chart_card.body.addWidget(self.chart_view, 1)
        self.chart_card.body.addWidget(self.chart_empty, 1)
        row.addWidget(self.chart_card, 2)

        recent = Card(tr("Recent analyses"))
        self.model = RowTableModel(
            [
                Column("started_at", tr("Started (UTC)")),
                Column("run_type", tr("Type")),
                Column("status", tr("Status"), "status"),
                Column("target_path", tr("Target"), "mono"),
            ]
        )
        self.table = make_table()
        self.table.setSortingEnabled(False)
        self.table.setModel(self.model)
        self.table.setColumnWidth(0, 150)
        self.table.setMinimumHeight(200)
        self.recent_empty = EmptyState(tr("No analyses yet. Start with one of the modules below."))
        recent.body.addWidget(self.table, 1)
        recent.body.addWidget(self.recent_empty, 1)
        row.addWidget(recent, 3)
        body.addLayout(row)

        body.addStretch(1)

    def _build_hero(self) -> QFrame:
        hero = QFrame()
        hero.setObjectName("Hero")
        row = QHBoxLayout(hero)
        row.setContentsMargins(24, 20, 24, 20)
        row.setSpacing(20)
        logo = QLabel()
        logo.setPixmap(logo_pixmap(84, white=True))
        row.addWidget(logo, 0, Qt.AlignmentFlag.AlignVCenter)
        words = QVBoxLayout()
        words.setSpacing(6)
        title = QLabel(tr("Welcome to Asgard"))
        title.setObjectName("HeroTitle")
        text = QLabel(
            tr(
                "Check file integrity, compare software versions, record evidence and "
                "verify signatures. Every result is stored in a tamper-evident database."
            )
        )
        text.setObjectName("HeroText")
        text.setWordWrap(True)
        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.quick_actions: dict[str, QPushButton] = {}
        for label, page in QUICK_ACTIONS:
            button = QPushButton(tr(label))
            button.setObjectName("HeroAction")
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _checked=False, p=page: self.navigate.emit(p))
            self.quick_actions[page] = button
            actions.addWidget(button)
        actions.addStretch(1)
        words.addWidget(title)
        words.addWidget(text)
        words.addSpacing(4)
        words.addLayout(actions)
        row.addLayout(words, 1)
        return hero

    def refresh(self) -> None:
        """Reload totals and the chart."""
        with self.context.open_database() as db:
            runs = RunRepository(db, AuditLog(db)).list_recent(10_000)
            baselines = BaselineRepository(db).list()
            checks = [e for e in AuditLog(db).entries() if e.event_type == "INTEGRITY_VERIFIED"]
        self.total_runs.set_value(len(runs))
        self.baselines.set_value(len(baselines))
        with_errors = sum(1 for r in runs if r.status is RunStatus.COMPLETED_WITH_ERRORS)
        self.with_errors.set_value(
            with_errors, status_style("completed_with_errors").color if with_errors else None
        )
        if checks:
            ok = bool(checks[-1].payload.get("ok"))
            style = status_style("verified" if ok else "mismatch")
            self.last_check.set_value(
                f"{style.symbol} {tr('Passed') if ok else tr('FAILED')}", style.color
            )
            self.last_check.caption.setText(
                tr("Last integrity check · {time} UTC", time=checks[-1].ts_utc[:16])
            )
        else:
            self.last_check.set_value(tr("Not run"))
        self.model.set_rows(run_rows(runs[:15]))
        self.table.setVisible(bool(runs))
        self.recent_empty.setVisible(not runs)
        latest = next((r for r in runs if r.run_type is RunType.INTEGRITY_COMPARE
                       and r.summary and "changes" in r.summary), None)  # fmt: skip
        self._draw_chart(latest.summary["changes"] if latest and latest.summary else None)

    def _draw_chart(self, changes: dict[str, Any] | None) -> None:
        self.chart.removeAllSeries()
        for axis in self.chart.axes():
            self.chart.removeAxis(axis)
        has_data = changes is not None and any(changes.get(k, 0) for k in CHART_ORDER)
        self.chart_view.setVisible(has_data)
        self.chart_empty.setVisible(not has_data)
        if changes is None or not has_data:
            if changes is not None:
                self.chart_empty.setText(tr("Latest comparison found no differences."))
            return
        # One stacked series: each category carries only its own coloured set.
        series = QHorizontalStackedBarSeries()
        labels = []
        order = CHART_ORDER[::-1]  # horizontal axes draw bottom-up; keep "Added" on top
        for key in order:
            style = status_style(key)
            bar = QBarSet(style.label)
            values = [0] * len(order)
            values[order.index(key)] = int(changes.get(key, 0))
            bar.append(values)
            bar.setColor(QColor(style.color))
            bar.setBorderColor(QColor(style.color))
            series.append(bar)
            labels.append(f"{style.label} ({int(changes.get(key, 0))})")
        series.setBarWidth(0.6)
        self.chart.addSeries(series)
        # Horizontal bars keep the category labels readable; integer ticks only.
        category_axis = QBarCategoryAxis()
        category_axis.append(labels)
        category_axis.setLabelsColor(QColor(COLORS["text.secondary"]))
        category_axis.setGridLineVisible(False)
        peak = max(int(changes.get(k, 0)) for k in CHART_ORDER)
        value_axis = QValueAxis()
        value_axis.setLabelFormat("%d")
        value_axis.setRange(0, peak)
        value_axis.setTickCount(min(peak, 5) + 1)
        value_axis.setLabelsColor(QColor(COLORS["text.secondary"]))
        value_axis.setGridLineColor(QColor(COLORS["border"]))
        self.chart.addAxis(category_axis, Qt.AlignmentFlag.AlignLeft)
        self.chart.addAxis(value_axis, Qt.AlignmentFlag.AlignBottom)
        series.attachAxis(category_axis)
        series.attachAxis(value_axis)
