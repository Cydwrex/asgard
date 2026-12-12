"""Settings page (opened from the gear button in the top bar)."""

from __future__ import annotations

from dataclasses import replace

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from asgard.config.settings import Settings
from asgard.core.diff_engine import ALL_METADATA_FIELDS
from asgard.core.enums import HashAlgorithm, SymlinkPolicy
from asgard.gui.context import AppContext
from asgard.gui.i18n import LANGUAGES, N_, tr
from asgard.gui.pages.base import Page

FIELD_LABELS = {
    "mtime_ns": N_("Modified time"),
    "atime_ns": N_("Access time (unreliable)"),
    "ctime_ns": N_("Inode change time (Linux)"),
    "birthtime_ns": N_("Creation time"),
    "mode": N_("Permissions (POSIX)"),
    "uid": N_("Owner ID"),
    "gid": N_("Group ID"),
    "owner": N_("Owner name"),
    "group": N_("Group name"),
    "readonly": N_("Read-only flag"),
}


def _hint(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("Hint")
    label.setWordWrap(True)
    return label


def _tab(*parts: QWidget | QFormLayout) -> QWidget:
    page = QWidget()
    page.setObjectName("SettingsTab")
    layout = QVBoxLayout(page)
    layout.setContentsMargins(20, 18, 20, 18)
    layout.setSpacing(10)
    for part in parts:
        if isinstance(part, QFormLayout):
            layout.addLayout(part)
        else:
            layout.addWidget(part)
    layout.addStretch(1)
    return page


class SettingsPage(Page):
    """Edit and save :class:`Settings`, grouped in tabs."""

    title = "Settings"
    subtitle = "Language and analysis defaults. Analysis changes apply to new analyses only."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(False)

        # General
        self.language_combo = QComboBox()
        self.language_combo.setMaximumWidth(280)
        for code, name in LANGUAGES.items():
            self.language_combo.addItem(name, code)
        general = QFormLayout()
        general.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        general.addRow(tr("Language"), self.language_combo)
        self.tabs.addTab(
            _tab(general, _hint(tr("The window reloads in the new language when you save."))),
            tr("General"),
        )

        # Scanning
        scan = QFormLayout()
        algos = QHBoxLayout()
        self.algo_boxes = {a.value: QCheckBox(a.value.upper().replace("SHA", "SHA-"))
                           for a in HashAlgorithm}  # fmt: skip
        for box in self.algo_boxes.values():
            algos.addWidget(box)
        algos.addStretch(1)
        scan.addRow(tr("Hash algorithms"), algos)
        self.symlink_combo = QComboBox()
        self.symlink_combo.addItem(tr("Record links (never followed)"), SymlinkPolicy.RECORD.value)
        self.symlink_combo.addItem(
            tr("Skip links (reported as skipped)"), SymlinkPolicy.SKIP.value
        )
        scan.addRow(tr("Symbolic links"), self.symlink_combo)
        self.excludes = QPlainTextEdit()
        self.excludes.setPlaceholderText(tr("One pattern per line, e.g. *.tmp or node_modules"))
        self.excludes.setFixedHeight(90)
        scan.addRow(tr("Exclude patterns"), self.excludes)
        self.tabs.addTab(
            _tab(scan, _hint(tr("Both SHA-256 and SHA-512 are computed in one pass by default."))),
            tr("Scanning"),
        )

        # Comparison
        compare = QFormLayout()
        self.tolerance = QSpinBox()
        self.tolerance.setRange(0, 60_000)
        self.tolerance.setSuffix(" ms")
        self.tolerance.setToolTip(
            tr("Use 2000 ms for FAT/exFAT volumes (2-second time resolution).")
        )
        compare.addRow(tr("Time tolerance"), self.tolerance)
        fields = QWidget()
        grid = QGridLayout(fields)
        grid.setContentsMargins(0, 0, 0, 0)
        self.field_boxes: dict[str, QCheckBox] = {}
        for i, name in enumerate(ALL_METADATA_FIELDS):
            box = QCheckBox(tr(FIELD_LABELS[name]))
            self.field_boxes[name] = box
            grid.addWidget(box, i // 2, i % 2)
        compare.addRow(tr("Metadata compared"), fields)
        self.tabs.addTab(
            _tab(compare, _hint(tr("A file counts as modified when its content hash differs; "
                                   "the fields above only add 'Metadata Changed' entries."))),
            tr("Comparison"),
        )  # fmt: skip

        # Storage
        storage = QFormLayout()
        self.db_path = QLineEdit()
        self.db_path.setObjectName("Mono")
        storage.addRow(tr("Database file"), self.db_path)
        note = _hint(tr("Settings file: {path}", path=context.store.path))
        note.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.tabs.addTab(_tab(storage, note), tr("Storage"))
        self.layout_.addWidget(self.tabs, 1)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        reset = QPushButton(tr("Restore defaults"))
        reset.clicked.connect(self.restore_defaults)
        self.save_button = QPushButton(tr("Save settings"))
        self.save_button.setObjectName("Primary")
        self.save_button.clicked.connect(self.save)
        buttons.addWidget(reset)
        buttons.addWidget(self.save_button)
        self.layout_.addLayout(buttons)
        if context.store.load_error:
            self.banner.show_message("warning", context.store.load_error)

    def restore_defaults(self) -> None:
        """Fill the form with defaults (database path kept); nothing is saved yet."""
        self.load(
            replace(
                Settings(),
                database_path=self.db_path.text(),
                language=str(self.language_combo.currentData()),
            )
        )

    def refresh(self) -> None:
        """Show the current settings."""
        self.load(self.context.settings)

    def load(self, s: Settings) -> None:
        """Fill the form from ``s``."""
        for value, box in self.algo_boxes.items():
            box.setChecked(value in s.algorithms)
        self.symlink_combo.setCurrentIndex(max(0, self.symlink_combo.findData(s.symlink_policy)))
        self.excludes.setPlainText("\n".join(s.exclude_patterns))
        for name, box in self.field_boxes.items():
            box.setChecked(name in s.compare_metadata_fields)
        self.tolerance.setValue(s.time_tolerance_ms)
        self.db_path.setText(s.database_path)
        self.language_combo.setCurrentIndex(max(0, self.language_combo.findData(s.language)))

    def collect(self) -> Settings:
        """Build settings from the form (not yet validated)."""
        return Settings(
            algorithms=tuple(v for v, b in self.algo_boxes.items() if b.isChecked()),
            symlink_policy=str(self.symlink_combo.currentData()),
            exclude_patterns=tuple(self.excludes.toPlainText().splitlines()),
            compare_metadata_fields=tuple(n for n, b in self.field_boxes.items() if b.isChecked()),
            time_tolerance_ms=self.tolerance.value(),
            database_path=self.db_path.text().strip(),
            language=str(self.language_combo.currentData()),
        )

    def save(self) -> None:
        """Validate and save."""
        if self.context.busy:
            self.banner.show_message("warning", tr("Wait until the running analysis finishes."))
            return
        try:
            self.context.update_settings(self.collect())
        except (ValueError, OSError) as exc:
            self.banner.show_message("error", tr("Settings not saved: {error}", error=exc))
            return
        self.banner.show_message("success", tr("Settings saved."))
        self.refresh()
