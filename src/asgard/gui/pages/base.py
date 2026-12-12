"""Base class and helpers for pages."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QLabel,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from asgard.gui.context import AppContext
from asgard.gui.widgets import Card, MessageBanner, PageHeader


class Page(QWidget):
    """A page in the main stack: header, message banner, content."""

    title = ""
    subtitle = ""

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.context = context
        self.layout_ = QVBoxLayout(self)
        self.layout_.setContentsMargins(24, 20, 24, 20)
        self.layout_.setSpacing(12)
        self.layout_.addWidget(PageHeader(self.title, self.subtitle))
        self.banner = MessageBanner()
        self.layout_.addWidget(self.banner)

    def refresh(self) -> None:
        """Reload data from the database (called when the page is shown)."""


def make_table() -> QTableView:
    """Sortable, row-selecting table view with the project defaults."""
    table = QTableView()
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setAlternatingRowColors(True)
    table.setSortingEnabled(True)
    table.verticalHeader().setVisible(False)
    table.horizontalHeader().setStretchLastSection(True)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    table.setWordWrap(False)
    return table


class PlaceholderPage(Page):
    """A page whose feature belongs to a later phase. It shows no fake data."""

    def __init__(
        self,
        context: AppContext,
        title: str,
        subtitle: str,
        phase: int,
        planned: list[str],
        parent: QWidget | None = None,
    ) -> None:
        self.title = title
        self.subtitle = subtitle
        super().__init__(context, parent)
        card = Card(f"Not available yet (phase {phase})")
        text = QLabel(
            "This module is part of a later development phase and has not been built. "
            "Nothing on this page is functional yet.\n\nPlanned:\n"
            + "\n".join(f"  • {item}" for item in planned)
        )
        text.setWordWrap(True)
        text.setObjectName("PlaceholderText")
        card.body.addWidget(text)
        self.layout_.addWidget(card)
        self.layout_.addStretch(1)
        self.phase = phase
