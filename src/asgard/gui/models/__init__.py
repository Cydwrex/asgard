"""Generic table model for result lists (rows are plain dicts)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from PySide6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QPersistentModelIndex,
    QSortFilterProxyModel,
    Qt,
)
from PySide6.QtGui import QBrush, QColor, QFont, QFontDatabase

from asgard.gui.theme.tokens import status_style

ROW_ROLE = Qt.ItemDataRole.UserRole + 1

_Index = QModelIndex | QPersistentModelIndex


@dataclass(frozen=True, slots=True)
class Column:
    """Table column. ``kind`` is ``text``, ``status``, ``mono``, ``hash`` or ``number``."""

    key: str
    title: str
    kind: str = "text"
    formatter: Callable[[Any], str] | None = None


class RowTableModel(QAbstractTableModel):
    """Read-only table over a list of dict rows."""

    def __init__(self, columns: Sequence[Column], parent: Any = None) -> None:
        super().__init__(parent)
        self.columns = list(columns)
        self.rows: list[dict[str, Any]] = []
        self._mono = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)

    def set_rows(self, rows: Sequence[dict[str, Any]]) -> None:
        """Replace all rows."""
        self.beginResetModel()
        self.rows = list(rows)
        self.endResetModel()

    def rowCount(self, parent: _Index = QModelIndex()) -> int:  # noqa: B008, N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: _Index = QModelIndex()) -> int:  # noqa: B008, N802
        return 0 if parent.isValid() else len(self.columns)

    def headerData(  # noqa: N802
        self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole
    ) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.columns[section].title
        return None

    def _text(self, column: Column, value: Any) -> str:
        if column.formatter is not None:
            return column.formatter(value)
        if value is None:
            return "–"
        if column.kind == "status":
            style = status_style(str(value))
            return f"{style.symbol} {style.label}"
        if column.kind == "hash":
            text = str(value)
            return f"{text[:12]}…" if len(text) > 12 else text
        if column.kind == "number" and isinstance(value, int):
            return f"{value:,}"
        return str(value)

    def data(self, index: _Index, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        column = self.columns[index.column()]
        value = row.get(column.key)
        if role == Qt.ItemDataRole.DisplayRole:
            return self._text(column, value)
        if role == Qt.ItemDataRole.ToolTipRole:
            return "" if value is None else str(value)
        if role == Qt.ItemDataRole.ForegroundRole and column.kind == "status" and value:
            return QBrush(QColor(status_style(str(value)).color))
        if role == Qt.ItemDataRole.FontRole:
            if column.kind in ("mono", "hash"):
                return self._mono
            if column.kind == "status":
                font = QFont()
                font.setBold(True)
                return font
        if role == Qt.ItemDataRole.TextAlignmentRole and column.kind == "number":
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        if role == ROW_ROLE:
            return row
        if role == Qt.ItemDataRole.UserRole:  # sort key
            return value if value is not None else ""
        return None


class StatusFilterProxy(QSortFilterProxyModel):
    """Filters rows by a set of allowed values in ``status_key`` plus free text."""

    def __init__(self, status_key: str, parent: Any = None) -> None:
        super().__init__(parent)
        self.status_key = status_key
        self.allowed: set[str] | None = None
        self.text = ""
        self.setSortRole(Qt.ItemDataRole.UserRole)

    def _refilter(self, apply: Callable[[], None]) -> None:
        # Qt >= 6.9 replaces invalidateFilter() with begin/endFilterChange().
        if hasattr(self, "beginFilterChange"):
            self.beginFilterChange()
            apply()
            self.endFilterChange()
        else:  # pragma: no cover - older Qt
            apply()
            self.invalidateFilter()

    def set_allowed(self, allowed: set[str] | None) -> None:
        """``None`` shows every status."""
        self._refilter(lambda: setattr(self, "allowed", allowed))

    def set_text(self, text: str) -> None:
        """Case-insensitive substring filter over the path column."""
        self._refilter(lambda: setattr(self, "text", text.lower()))

    def filterAcceptsRow(self, source_row: int, source_parent: _Index) -> bool:  # noqa: N802
        model = self.sourceModel()
        if not isinstance(model, RowTableModel):
            return True
        row = model.rows[source_row]
        if self.allowed is not None and str(row.get(self.status_key)) not in self.allowed:
            return False
        return not self.text or self.text in str(row.get("rel_path", "")).lower()
