"""Files shipped with Asgard: fonts (SIL OFL 1.1), sample YARA rules and the logo.

Paths resolve inside the installed package, a source checkout and a
PyInstaller bundle alike.
"""

from __future__ import annotations

from importlib.resources import as_file, files
from pathlib import Path

FONT_FILES = {
    "regular": "Inter-Regular.ttf",
    "semibold": "Inter-SemiBold.ttf",
    "bold": "Inter-Bold.ttf",
    "mono": "JetBrainsMono-Regular.ttf",
}


def resource_path(*parts: str) -> Path:
    """Filesystem path of a packaged resource (the package is never zipped)."""
    with as_file(files(__name__).joinpath(*parts)) as path:
        return Path(path)


def font_path(kind: str) -> Path:
    """Path of a bundled font: ``regular``, ``semibold``, ``bold`` or ``mono``."""
    return resource_path("fonts", FONT_FILES[kind])


def sample_rules_path() -> Path:
    """Folder with the harmless sample YARA rules."""
    return resource_path("yara_rules")
