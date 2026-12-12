"""Base class and helpers for pages."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from asgard.gui.context import AppContext
from asgard.gui.i18n import tr
from asgard.gui.widgets import MessageBanner, PageHeader


class Page(QWidget):
    """A page in the main stack: header, message banner, content.

    ``title`` and ``subtitle`` are English source strings, translated when shown.
    """

    title = ""
    subtitle = ""

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.context = context
        self.layout_ = QVBoxLayout(self)
        self.layout_.setContentsMargins(24, 20, 24, 20)
        self.layout_.setSpacing(12)
        self.layout_.addWidget(PageHeader(tr(self.title), tr(self.subtitle)))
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
