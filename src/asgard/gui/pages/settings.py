"""Settings page."""

from __future__ import annotations

from dataclasses import replace

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QWidget,
)

from asgard.config.settings import Settings
from asgard.core.diff_engine import ALL_METADATA_FIELDS
from asgard.core.enums import HashAlgorithm, SymlinkPolicy
from asgard.gui.context import AppContext
from asgard.gui.pages.base import Page
from asgard.gui.widgets import Card

FIELD_LABELS = {
    "mtime_ns": "Modified time",
    "atime_ns": "Access time (unreliable)",
    "ctime_ns": "Inode change time (Linux)",
    "birthtime_ns": "Creation time",
    "mode": "Permissions (POSIX)",
    "uid": "Owner ID",
    "gid": "Group ID",
    "owner": "Owner name",
    "group": "Group name",
    "readonly": "Read-only flag",
}


class SettingsPage(Page):
    """Edit and save :class:`Settings`."""

    title = "Settings"
    subtitle = "Scan and comparison defaults. Changes apply to new analyses only."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        scan = Card("Scanning")
        form = QFormLayout()
        algos = QHBoxLayout()
        self.algo_boxes = {a.value: QCheckBox(a.value.upper().replace("SHA", "SHA-"))
                           for a in HashAlgorithm}  # fmt: skip
        for box in self.algo_boxes.values():
            algos.addWidget(box)
        algos.addStretch(1)
        form.addRow("Hash algorithms", algos)
        self.symlink_combo = QComboBox()
        self.symlink_combo.addItem("Record links (never followed)", SymlinkPolicy.RECORD.value)
        self.symlink_combo.addItem("Skip links (reported as skipped)", SymlinkPolicy.SKIP.value)
        form.addRow("Symbolic links", self.symlink_combo)
        self.excludes = QPlainTextEdit()
        self.excludes.setPlaceholderText("One pattern per line, e.g. *.tmp or node_modules")
        self.excludes.setFixedHeight(80)
        form.addRow("Exclude patterns", self.excludes)
        scan.body.addLayout(form)
        self.layout_.addWidget(scan)

        compare = Card("Comparison")
        cform = QFormLayout()
        fields = QWidget()
        grid = QHBoxLayout(fields)
        grid.setContentsMargins(0, 0, 0, 0)
        self.field_boxes: dict[str, QCheckBox] = {}
        column_a, column_b = QFormLayout(), QFormLayout()
        for i, name in enumerate(ALL_METADATA_FIELDS):
            box = QCheckBox(FIELD_LABELS[name])
            self.field_boxes[name] = box
            (column_a if i % 2 == 0 else column_b).addRow(box)
        grid.addLayout(column_a)
        grid.addLayout(column_b)
        cform.addRow("Metadata compared", fields)
        self.tolerance = QSpinBox()
        self.tolerance.setRange(0, 60_000)
        self.tolerance.setSuffix(" ms")
        self.tolerance.setToolTip("Use 2000 ms for FAT/exFAT volumes (2-second time resolution).")
        cform.addRow("Time tolerance", self.tolerance)
        compare.body.addLayout(cform)
        self.layout_.addWidget(compare)

        storage = Card("Storage")
        sform = QFormLayout()
        self.db_path = QLineEdit()
        self.db_path.setObjectName("Mono")
        sform.addRow("Database file", self.db_path)
        storage.body.addLayout(sform)
        note = QLabel(f"Settings file: {context.store.path}")
        note.setObjectName("PageSubtitle")
        note.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        storage.body.addWidget(note)
        self.layout_.addWidget(storage)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        reset = QPushButton("Restore defaults")
        reset.clicked.connect(self.restore_defaults)
        self.save_button = QPushButton("Save settings")
        self.save_button.setObjectName("Primary")
        self.save_button.clicked.connect(self.save)
        buttons.addWidget(reset)
        buttons.addWidget(self.save_button)
        self.layout_.addLayout(buttons)
        self.layout_.addStretch(1)
        if context.store.load_error:
            self.banner.show_message("warning", context.store.load_error)

    def restore_defaults(self) -> None:
        """Fill the form with defaults (database path kept); nothing is saved yet."""
        self.load(replace(Settings(), database_path=self.db_path.text()))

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

    def collect(self) -> Settings:
        """Build settings from the form (not yet validated)."""
        return Settings(
            algorithms=tuple(v for v, b in self.algo_boxes.items() if b.isChecked()),
            symlink_policy=str(self.symlink_combo.currentData()),
            exclude_patterns=tuple(self.excludes.toPlainText().splitlines()),
            compare_metadata_fields=tuple(n for n, b in self.field_boxes.items() if b.isChecked()),
            time_tolerance_ms=self.tolerance.value(),
            database_path=self.db_path.text().strip(),
        )

    def save(self) -> None:
        """Validate and save."""
        if self.context.busy:
            self.banner.show_message("warning", "Wait until the running analysis finishes.")
            return
        try:
            self.context.update_settings(self.collect())
        except (ValueError, OSError) as exc:
            self.banner.show_message("error", f"Settings not saved: {exc}")
            return
        self.banner.show_message("success", "Settings saved.")
        self.refresh()
