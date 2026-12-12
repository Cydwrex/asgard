"""GUI fixtures. Tests run headless (offscreen platform) on CI."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from collections.abc import Iterator
from pathlib import Path

import pytest
from pytestqt.qtbot import QtBot

from asgard.app import create_application
from asgard.config.settings import Settings, SettingsStore
from asgard.gui.context import AppContext
from asgard.gui.main_window import MainWindow


@pytest.fixture(autouse=True)
def english_interface() -> Iterator[None]:
    """Each GUI test starts (and leaves the process) in English."""
    from asgard.gui.i18n import set_language

    set_language("en")
    yield
    set_language("en")


@pytest.fixture
def context(tmp_path: Path, qapp: object) -> AppContext:
    """App context with settings and database in a temporary folder."""
    create_application([])
    store = SettingsStore(tmp_path / "config" / "settings.json")
    store.save(Settings(database_path=str(tmp_path / "data" / "asgard.db")))
    return AppContext(store)


@pytest.fixture
def window(qtbot: QtBot, context: AppContext) -> Iterator[MainWindow]:
    """Shown main window; waits for any running job on teardown."""
    win = MainWindow(context)
    qtbot.addWidget(win)
    win.show()
    yield win
    if context.busy:
        context.cancel_job()
        qtbot.waitUntil(lambda: not context.busy, timeout=15_000)
