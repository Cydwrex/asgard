"""Application entry point: ``python -m asgard`` or the ``asgard`` command.

``asgard`` starts the GUI; ``asgard --version`` and ``asgard --self-check`` run
without a display.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from typing import TYPE_CHECKING

from asgard import APP_NAME, __version__

if TYPE_CHECKING:
    from PySide6.QtWidgets import QApplication

_log = logging.getLogger("asgard.app")


def create_application(argv: Sequence[str] | None = None) -> QApplication:
    """Create and style the ``QApplication`` (Fusion style for identical look on all OSes)."""
    from PySide6.QtWidgets import QApplication, QStyleFactory

    from asgard.gui.icons import app_icon
    from asgard.gui.theme import build_stylesheet

    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication(list(argv or sys.argv))
    app.setApplicationName(APP_NAME)
    app.setDesktopFileName("asgard")  # matches asgard.desktop (taskbar icon on Wayland)
    app.setOrganizationName(APP_NAME)
    app.setApplicationVersion(__version__)
    register_fonts()
    app.setStyle(QStyleFactory.create("Fusion"))
    app.setStyleSheet(build_stylesheet())
    app.setWindowIcon(app_icon())
    return app


def register_fonts() -> list[str]:
    """Load the bundled Inter and JetBrains Mono fonts; returns the families loaded."""
    from PySide6.QtGui import QFontDatabase

    from asgard.resources import FONT_FILES, font_path

    families: list[str] = []
    for kind in FONT_FILES:
        font_id = QFontDatabase.addApplicationFont(str(font_path(kind)))
        if font_id < 0:  # the stylesheet falls back to system fonts
            _log.warning("could not load bundled font %s", font_path(kind))
            continue
        families += QFontDatabase.applicationFontFamilies(font_id)
    return sorted(set(families))


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    """Command-line options."""
    parser = argparse.ArgumentParser(
        prog="asgard",
        description=f"{APP_NAME}: digital forensics and software integrity analyzer "
        "(education / lab use).",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="run a headless check of this installation in a temporary folder and exit",
    )
    parser.add_argument(
        "--no-gui-check", action="store_true", help="with --self-check: skip the GUI check"
    )
    args, _qt_args = parser.parse_known_args(list(argv))  # Qt options pass through
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Start the GUI (or a command-line action) and return the exit code."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    args = parse_args(arguments)
    if args.self_check:
        from asgard.selfcheck import run_self_check

        return run_self_check(gui=not args.no_gui_check)

    from asgard.config.settings import SettingsStore
    from asgard.gui.main_window import WindowManager
    from asgard.logsetup import install_exception_hooks, setup_logging

    log_path = setup_logging()
    app = create_application([sys.argv[0], *arguments])
    install_exception_hooks(_show_unexpected_error, log_path)
    manager = WindowManager(SettingsStore(), verify_on_start=True)
    assert manager.window is not None
    manager.window.show()
    code = int(app.exec())
    _log.info("Asgard exited with code %s", code)
    return code


def _show_unexpected_error(summary: str, log_path: str) -> None:
    """Message box for an error nobody expected; the details are in the log."""
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QMessageBox

    if QApplication.instance() is None:
        return
    box = QMessageBox(QMessageBox.Icon.Critical, f"{APP_NAME}: unexpected error",
                      f"An unexpected error occurred:\n\n{summary}\n\nThe details were "
                      f"written to {log_path}. Results already stored and sealed are not "
                      "affected.")  # fmt: skip
    box.setTextFormat(Qt.TextFormat.PlainText)  # the summary may contain file names
    box.exec()


if __name__ == "__main__":
    raise SystemExit(main())
