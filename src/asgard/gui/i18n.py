"""User-interface translation: English source strings, Turkish catalogue.

The English text is the lookup key, so an untranslated string still shows in
English instead of breaking. Calling :func:`tr` at import time would freeze the
language before the user's choice is applied, so module-level strings are only
marked with :func:`N_` and translated where they are shown.

Only the GUI is translated. Reports, the CLI, log files and error details that
come from lower layers stay in English (they are technical records).
"""

from __future__ import annotations

from asgard.gui.locale.tr import CATALOG as _TURKISH

LANGUAGES: dict[str, str] = {"en": "English", "tr": "Türkçe"}
DEFAULT_LANGUAGE = "en"

_CATALOGS: dict[str, dict[str, str]] = {"en": {}, "tr": _TURKISH}
_current = DEFAULT_LANGUAGE


def set_language(code: str) -> None:
    """Switch the active language (unknown codes fall back to English)."""
    global _current
    _current = code if code in _CATALOGS else DEFAULT_LANGUAGE


def current_language() -> str:
    """Code of the active language."""
    return _current


def tr(text: str, /, **values: object) -> str:
    """Translate ``text`` and fill ``{name}`` placeholders from ``values``."""
    translated = _CATALOGS[_current].get(text, text)
    return translated.format(**values) if values else translated


def N_(text: str, /) -> str:  # noqa: N802 - gettext convention
    """Mark ``text`` for translation without translating it (module-level constants)."""
    return text
