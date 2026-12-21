"""Shared widgets used by every page."""

from __future__ import annotations

from typing import ClassVar

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from asgard.core.progress import ProgressEvent
from asgard.gui.i18n import tr
from asgard.gui.theme.tokens import COLORS, status_style


def badge_text(status: str) -> str:
    """``"✓ Completed"`` style text: symbol + label, never colour alone."""
    style = status_style(status)
    return f"{style.symbol} {style.label}"


class StatusBadge(QLabel):
    """Coloured status label with symbol and text."""

    def __init__(self, status: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.set_status(status)

    def set_status(self, status: str) -> None:
        """Show ``status`` (empty hides the badge)."""
        self.status = status
        if not status:
            self.clear()
            self.hide()
            return
        style = status_style(status)
        self.setText(badge_text(status))
        self.setStyleSheet(
            f"color: {style.color}; border: 1px solid {style.color}; border-radius: 6px;"
            " padding: 2px 8px; font-weight: 600;"
        )
        self.show()


class Card(QFrame):
    """Surface panel with an optional title."""

    def __init__(self, title: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(16, 16, 16, 16)
        self.body.setSpacing(8)
        if title:
            label = QLabel(title)
            label.setObjectName("SectionTitle")
            self.body.addWidget(label)


class StatCard(Card):
    """Big number with a caption (Dashboard)."""

    def __init__(self, caption: str, parent: QWidget | None = None) -> None:
        super().__init__(parent=parent)
        self.setObjectName("StatCard")
        self.value = QLabel("–")
        self.value.setObjectName("StatValue")
        self.caption = QLabel(caption)
        self.caption.setObjectName("StatLabel")
        self.body.addWidget(self.value)
        self.body.addWidget(self.caption)

    def set_value(self, value: object, color: str | None = None) -> None:
        """Update the number."""
        self.value.setText(str(value))
        self.value.setStyleSheet(f"color: {color};" if color else "")


class PageHeader(QWidget):
    """Page title + one-line description."""

    def __init__(self, title: str, subtitle: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 8)
        layout.setSpacing(2)
        t = QLabel(title)
        t.setObjectName("PageTitle")
        s = QLabel(subtitle)
        s.setObjectName("PageSubtitle")
        s.setWordWrap(True)
        layout.addWidget(t)
        layout.addWidget(s)


class MessageBanner(QFrame):
    """One consistent way to show info, success, warning and error messages."""

    KINDS: ClassVar[dict[str, tuple[str, str]]] = {
        "info": ("accent", "i"),
        "success": ("completed", "✓"),
        "warning": ("completed_with_errors", "!"),
        "error": ("failed", "✕"),
    }

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)
        self.label = QLabel()
        self.label.setTextFormat(Qt.TextFormat.PlainText)  # messages contain file names
        self.label.setWordWrap(True)
        self.label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        close = QPushButton("✕")
        close.setObjectName("BannerClose")
        close.setFixedWidth(28)
        close.setToolTip(tr("Dismiss"))
        close.clicked.connect(self.hide)
        layout.addWidget(self.label, 1)
        layout.addWidget(close)
        self.kind = ""
        self.hide()

    def show_message(self, kind: str, text: str) -> None:
        """Display ``text``; ``kind`` is info, success, warning or error."""
        key, symbol = self.KINDS[kind]
        color = COLORS["accent"] if key == "accent" else status_style(key).color
        self.kind = kind
        self.label.setText(f"{symbol}  {text}")
        self.setStyleSheet(
            f"MessageBanner {{ border: 1px solid {color}; border-radius: 6px;"
            f" background: {COLORS['bg.surface']}; }}"
            f" QLabel {{ color: {COLORS['text.primary']}; }}"
        )
        self.show()


class HashLabel(QWidget):
    """Monospace, shortened hash with the full value in the tooltip and a copy button."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.label = QLabel("–")
        self.label.setObjectName("Mono")
        self.copy = QPushButton(tr("Copy"))
        self.copy.setEnabled(False)
        self.copy.clicked.connect(self._copy)
        layout.addWidget(self.label, 1)
        layout.addWidget(self.copy)
        self.value = ""

    def set_hash(self, value: str | None) -> None:
        """Show ``value`` shortened as ``a3f9…7c21``."""
        self.value = value or ""
        self.label.setText(f"{value[:8]}…{value[-8:]}" if value else "–")
        self.label.setToolTip(self.value)
        self.copy.setEnabled(bool(value))

    def _copy(self) -> None:
        QGuiApplication.clipboard().setText(self.value)


class PathPicker(QWidget):
    """Path field with Browse buttons; reminds the user that access is read-only."""

    changed = Signal(str)

    def __init__(
        self,
        placeholder: str = "",
        parent: QWidget | None = None,
        *,
        allow_file: bool = True,
        read_only_hint: bool = True,
    ) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.edit = QLineEdit()
        self.edit.setPlaceholderText(placeholder or tr("Choose a folder or file"))
        if read_only_hint:
            self.edit.setToolTip(tr("Asgard only reads this location; nothing is modified."))
        self.edit.textChanged.connect(self.changed.emit)
        folder = QPushButton(tr("Folder…"))
        folder.clicked.connect(self._pick_folder)
        file = QPushButton(tr("File…"))
        file.clicked.connect(self._pick_file)
        layout.addWidget(self.edit, 1)
        layout.addWidget(folder)
        layout.addWidget(file)
        file.setVisible(allow_file)

    @property
    def path(self) -> str:
        """Current path (stripped)."""
        return self.edit.text().strip()

    def set_path(self, path: str) -> None:
        """Set the path programmatically."""
        self.edit.setText(path)

    def _pick_folder(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, tr("Select folder"), self.path)
        if chosen:
            self.set_path(chosen)

    def _pick_file(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(self, tr("Select file"), self.path)
        if chosen:
            self.set_path(chosen)


def _human_bytes(n: int) -> str:
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


class JobProgressPanel(Card):
    """Progress of a running job: activity bar, counters, current path, Cancel."""

    cancel_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent=parent)
        self.title = QLabel(tr("Working…"))
        self.title.setObjectName("SectionTitle")
        self.bar = QProgressBar()
        self.bar.setRange(0, 0)  # total unknown while walking: busy indicator
        self.bar.setTextVisible(False)
        self.counters = QLabel()
        self.current = QLabel()
        self.current.setObjectName("Mono")
        self.current.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.cancel_button = QPushButton(tr("Cancel"))
        self.cancel_button.clicked.connect(self._cancel)
        row = QHBoxLayout()
        row.addWidget(self.title, 1)
        row.addWidget(self.cancel_button)
        self.body.addLayout(row)
        self.body.addWidget(self.bar)
        self.body.addWidget(self.counters)
        self.body.addWidget(self.current)
        self.hide()

    def start(self, title: str) -> None:
        """Show the panel for a new job."""
        self.title.setText(title)
        self.counters.setText(tr("Starting…"))
        self.current.setText("")
        self.cancel_button.setEnabled(True)
        self.cancel_button.setText(tr("Cancel"))
        self.show()

    def update_progress(self, event: ProgressEvent) -> None:
        """Show the latest progress event."""
        self.counters.setText(
            tr(
                "{entries} entries · {size} hashed",
                entries=f"{event.entries_done:,}",
                size=_human_bytes(event.bytes_done),
            )
        )
        self.current.setText(event.current_path)

    def _cancel(self) -> None:
        self.cancel_button.setEnabled(False)
        self.cancel_button.setText(tr("Cancelling…"))
        self.cancel_requested.emit()

    def stop(self) -> None:
        """Hide the panel."""
        self.hide()


class EmptyState(QLabel):
    """Centered hint shown instead of an empty table."""

    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setWordWrap(True)
        self.setStyleSheet(f"color: {COLORS['text.secondary']}; padding: 32px;")
