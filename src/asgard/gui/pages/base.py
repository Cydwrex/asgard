"""Base class and helpers for pages."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from asgard.gui.context import AppContext
from asgard.gui.i18n import tr
from asgard.gui.models import RowTableModel
from asgard.gui.widgets import MessageBanner, PageHeader


class Page(QWidget):
    """A page in the main stack: header, message banner, content.

    ``title`` and ``subtitle`` are English source strings, translated when shown.
    """

    title = ""
    subtitle = ""
    clearable = False
    """Analysis pages show a "Clear results" button in their header."""

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Page")
        self.context = context
        self.layout_ = QVBoxLayout(self)
        self.layout_.setContentsMargins(24, 20, 24, 20)
        self.layout_.setSpacing(12)
        header = QHBoxLayout()
        header.addWidget(PageHeader(tr(self.title), tr(self.subtitle)), 1)
        self.clear_button: QPushButton | None = None
        if self.clearable:
            self.clear_button = QPushButton(tr("Clear results"))
            self.clear_button.setToolTip(
                tr(
                    "Empties the result list, details and messages on this page. "
                    "Recorded analyses stay in Analysis History."
                )
            )
            self.clear_button.clicked.connect(self.clear_results)
            header.addWidget(self.clear_button, 0, Qt.AlignmentFlag.AlignTop)
        self.layout_.addLayout(header)
        self.banner = MessageBanner()
        self.layout_.addWidget(self.banner)

    def refresh(self) -> None:
        """Reload data from the database (called when the page is shown)."""

    def clear_results(self) -> None:
        """Empty what this page shows; nothing in the database is touched.

        Clears the ``model`` table, the ``detail`` panel, the ``search`` field and
        the message banner where a page has them; pages extend this for extras.
        """
        model = getattr(self, "model", None)
        if isinstance(model, RowTableModel):
            model.set_rows([])
        for name in ("detail", "search"):
            widget = getattr(self, name, None)
            if isinstance(widget, QPlainTextEdit | QLineEdit):
                widget.clear()
        self.banner.hide()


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
