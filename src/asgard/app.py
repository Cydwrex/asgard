"""Application entry point: ``python -m asgard`` or the ``asgard`` command."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from typing import TYPE_CHECKING

from asgard import APP_NAME

if TYPE_CHECKING:
    from PySide6.QtWidgets import QApplication


def create_application(argv: Sequence[str] | None = None) -> QApplication:
    """Create and style the ``QApplication`` (Fusion style for identical look on all OSes)."""
    from PySide6.QtWidgets import QApplication, QStyleFactory

    from asgard.gui.theme import build_stylesheet

    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication(list(argv or sys.argv))
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(APP_NAME)
    app.setStyle(QStyleFactory.create("Fusion"))
    app.setStyleSheet(build_stylesheet())
    return app


def main(argv: Sequence[str] | None = None) -> int:
    """Start the GUI and return the exit code."""
    from asgard.config.settings import SettingsStore
    from asgard.gui.context import AppContext
    from asgard.gui.main_window import MainWindow

    app = create_application(argv)
    context = AppContext(SettingsStore())
    window = MainWindow(context)
    window.show()
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
