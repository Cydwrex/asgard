"""Translation coverage: every user-visible GUI string has a Turkish entry.

The checks read the GUI source with ``ast``, so a new label written without
``tr()`` (or a ``tr()`` string missing from the catalogue) fails here instead of
showing up in English in the Turkish interface.
"""

from __future__ import annotations

import ast
import re
import string
from collections.abc import Iterator
from pathlib import Path

import pytest

from asgard.gui import i18n
from asgard.gui.locale.tr import CATALOG

GUI = Path(i18n.__file__).parent
SOURCES = sorted(p for p in GUI.rglob("*.py") if "locale" not in p.parts)

# Calls that put text on screen, and which positional arguments are that text
# (None = every positional argument).
TEXT_SINKS: dict[str, tuple[int, ...] | None] = {
    "QLabel": (0,),
    "QPushButton": (0,),
    "QCheckBox": (0,),
    "QRadioButton": (0,),
    "QToolButton": (0,),
    "QGroupBox": (0,),
    "QListWidgetItem": (0,),
    "Card": (0,),
    "StatCard": (0,),
    "EmptyState": (0,),
    "PathPicker": (0,),
    "setText": (0,),
    "setToolTip": (0,),
    "setPlaceholderText": (0,),
    "setWindowTitle": (0,),
    "setTitle": (0,),
    "setSuffix": (0,),
    "addTab": (1,),
    "addRow": (0,),
    "addItem": (0,),
    "show_message": (1,),
    "Column": (1,),
    "run_job": (0,),
    "question": (1, 2),
    "information": (1, 2),
    "warning": (1, 2),
    "critical": (1, 2),
    "getOpenFileName": (1, 3),
    "getSaveFileName": (1, 3),
    "getExistingDirectory": (1,),
    "start": (0,),
    "set_value": (0,),
}
# Literal text that is the same in every language.
NEUTRAL = {"Asgard", " ms", "SHA-256", "SHA-512", "YARA"}


def _name(func: ast.expr) -> str:
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _calls(tree: ast.AST) -> Iterator[ast.Call]:
    return (node for node in ast.walk(tree) if isinstance(node, ast.Call))


def _marked() -> list[tuple[Path, int, str]]:
    """Every literal passed to ``tr()`` / ``N_()`` and every page title/subtitle."""
    found = []
    for path in SOURCES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for call in _calls(tree):
            if _name(call.func) in ("tr", "N_") and call.args:
                arg = call.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    found.append((path, call.lineno, arg.value))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for stmt in node.body:
                    if (
                        isinstance(stmt, ast.Assign)
                        and len(stmt.targets) == 1
                        and isinstance(stmt.targets[0], ast.Name)
                        and stmt.targets[0].id in ("title", "subtitle")
                        and isinstance(stmt.value, ast.Constant)
                        and stmt.value.value
                    ):
                        found.append((path, stmt.lineno, str(stmt.value.value)))
    return found


def _fields(text: str) -> set[str]:
    return {name for _, name, _, _ in string.Formatter().parse(text) if name}


def _is_text(node: ast.expr) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        words = re.sub(r"<[^>]*>", "", node.value)  # HTML markup is not text
        return bool(re.search(r"[A-Za-z]", words)) and node.value not in NEUTRAL
    if isinstance(node, ast.JoinedStr):
        return any(_is_text(part) for part in node.values if isinstance(part, ast.Constant))
    return False


def test_every_marked_string_has_a_turkish_entry() -> None:
    missing = sorted({text for _, _, text in _marked() if text not in CATALOG})
    assert not missing, "add to gui/locale/tr.py:\n" + "\n".join(repr(m) for m in missing)


def test_translations_keep_their_placeholders() -> None:
    wrong = [key for key, value in CATALOG.items() if _fields(key) != _fields(value)]
    assert not wrong


def test_catalogue_has_no_unused_entries() -> None:
    used = {text for _, _, text in _marked()}
    from asgard.gui.theme.tokens import STATUS_STYLES

    used |= {style.label for style in STATUS_STYLES.values()}
    unused = sorted(set(CATALOG) - used)
    assert not unused, unused


def test_status_labels_are_translated() -> None:
    from asgard.gui.theme.tokens import STATUS_STYLES

    missing = [s.label for s in STATUS_STYLES.values() if s.label not in CATALOG]
    assert not missing


def test_no_untranslated_text_reaches_widgets() -> None:
    offenders = []
    for path in SOURCES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for call in _calls(tree):
            positions = TEXT_SINKS.get(_name(call.func), ())
            for index, arg in enumerate(call.args):
                if (positions is None or index in positions) and _is_text(arg):
                    offenders.append(f"{path.relative_to(GUI)}:{call.lineno}")
    assert not offenders, offenders


@pytest.fixture
def turkish() -> Iterator[None]:
    i18n.set_language("tr")
    yield
    i18n.set_language("en")


def test_tr_translates_and_formats(turkish: None) -> None:
    assert i18n.tr("Settings") == CATALOG["Settings"]
    assert "7" in i18n.tr("Version {version}", version="7")
    assert i18n.tr("text that is not in the catalogue") == "text that is not in the catalogue"


def test_unknown_language_falls_back_to_english() -> None:
    i18n.set_language("xx")
    assert i18n.current_language() == "en"
    assert i18n.tr("Settings") == "Settings"
