"""Dashboard: totals, latest comparison breakdown and recent analyses."""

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
from PySide6.QtCore import QMargins, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QWidget

from asgard.core.enums import RunStatus, RunType
from asgard.gui.context import AppContext
from asgard.gui.models import Column, RowTableModel
from asgard.gui.pages.base import Page, make_table
from asgard.gui.pages.history import run_rows
from asgard.gui.theme.tokens import COLORS, status_style
from asgard.gui.widgets import Card, EmptyState, StatCard
from asgard.storage.audit import AuditLog
from asgard.storage.repositories import BaselineRepository, RunRepository

CHART_ORDER = ("added", "modified", "deleted", "metadata_changed", "error")


class DashboardPage(Page):
    """Overview of the database contents."""

    title = "Dashboard"
    subtitle = "Overview of recorded analyses. Results are technical observations, not proof."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        stats = QGridLayout()
        stats.setSpacing(12)
        self.total_runs = StatCard("Analyses recorded")
        self.baselines = StatCard("Baselines")
        self.with_errors = StatCard("Runs with unreadable entries")
        self.last_check = StatCard("Last integrity check")
        for i, card in enumerate((self.total_runs, self.baselines, self.with_errors,
                                  self.last_check)):  # fmt: skip
            stats.addWidget(card, 0, i)
        self.layout_.addLayout(stats)

        row = QHBoxLayout()
        row.setSpacing(12)
        self.chart_card = Card("Latest comparison")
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
        self.chart_view.setMinimumHeight(220)
        self.chart_empty = EmptyState("No comparison yet. Run one on the File Integrity page.")
        self.chart_card.body.addWidget(self.chart_view, 1)
        self.chart_card.body.addWidget(self.chart_empty, 1)
        row.addWidget(self.chart_card, 2)

        recent = Card("Recent analyses")
        self.model = RowTableModel(
            [
                Column("started_at", "Started (UTC)"),
                Column("run_type", "Type"),
                Column("status", "Status", "status"),
                Column("target_path", "Target", "mono"),
            ]
        )
        self.table = make_table()
        self.table.setSortingEnabled(False)
        self.table.setModel(self.model)
        self.table.setColumnWidth(0, 150)
        recent.body.addWidget(self.table)
        row.addWidget(recent, 3)
        self.layout_.addLayout(row, 1)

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
                f"{style.symbol} {'Passed' if ok else 'FAILED'}", style.color
            )
            self.last_check.caption.setText(f"Last integrity check · {checks[-1].ts_utc[:16]} UTC")
        else:
            self.last_check.set_value("Not run")
        self.model.set_rows(run_rows(runs[:15]))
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
                self.chart_empty.setText("Latest comparison found no differences.")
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
