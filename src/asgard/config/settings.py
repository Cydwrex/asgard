"""User settings stored as JSON in the platform's config folder.

Windows: ``%APPDATA%\\Asgard\\settings.json``; Linux: ``~/.config/asgard/settings.json``.
The database lives in the user data folder unless the user picks another path.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from platformdirs import user_config_dir, user_data_dir

from asgard.core.diff_engine import ALL_METADATA_FIELDS, DEFAULT_METADATA_FIELDS, CompareOptions
from asgard.core.enums import HashAlgorithm, SymlinkPolicy
from asgard.core.walker import ScanOptions

APP_DIR_NAME = "Asgard"
SUPPORTED_LANGUAGES = ("en", "tr")  # GUI languages; English is the source text


def default_config_path() -> Path:
    """Location of ``settings.json``."""
    return Path(user_config_dir(APP_DIR_NAME, appauthor=False)) / "settings.json"


def default_database_path() -> Path:
    """Default location of the analysis database."""
    return Path(user_data_dir(APP_DIR_NAME, appauthor=False)) / "asgard.db"


@dataclass(frozen=True, slots=True)
class Settings:
    """Everything the user can change on the Settings page."""

    algorithms: tuple[str, ...] = ("sha256", "sha512")
    symlink_policy: str = SymlinkPolicy.RECORD.value
    exclude_patterns: tuple[str, ...] = ()
    compare_metadata_fields: tuple[str, ...] = DEFAULT_METADATA_FIELDS
    time_tolerance_ms: int = 0
    database_path: str = field(default_factory=lambda: str(default_database_path()))
    language: str = "en"

    def validated(self) -> Settings:
        """Return a copy with invalid values rejected (raises ``ValueError``)."""
        algos = tuple(HashAlgorithm(a).value for a in self.algorithms)
        if not algos:
            raise ValueError("select at least one hash algorithm")
        SymlinkPolicy(self.symlink_policy)
        unknown = set(self.compare_metadata_fields) - set(ALL_METADATA_FIELDS)
        if unknown:
            raise ValueError(f"unknown metadata fields: {sorted(unknown)}")
        if self.time_tolerance_ms < 0:
            raise ValueError("time tolerance must be zero or positive")
        if not self.database_path.strip():
            raise ValueError("database path is empty")
        if self.language not in SUPPORTED_LANGUAGES:
            raise ValueError(f"unsupported language: {self.language!r}")
        patterns = tuple(p.strip() for p in self.exclude_patterns if p.strip())
        return replace(self, algorithms=algos, exclude_patterns=patterns)

    def scan_options(self) -> ScanOptions:
        """Scan options for services."""
        return ScanOptions(
            algorithms=tuple(HashAlgorithm(a) for a in self.algorithms),
            symlink_policy=SymlinkPolicy(self.symlink_policy),
            exclude_patterns=self.exclude_patterns,
        )

    def compare_options(self) -> CompareOptions:
        """Compare options for services."""
        return CompareOptions(
            metadata_fields=self.compare_metadata_fields,
            time_tolerance_ns=self.time_tolerance_ms * 1_000_000,
        )

    def to_json(self) -> dict[str, Any]:
        """Serialisable mapping."""
        data = asdict(self)
        return {k: list(v) if isinstance(v, tuple) else v for k, v in data.items()}

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Settings:
        """Build from a mapping, ignoring unknown keys and keeping defaults for missing ones.

        Raises ``ValueError`` when a value has the wrong type (for example a number
        where a path is expected), so a hand-edited file cannot crash the program.
        """
        if not isinstance(data, dict):
            raise ValueError("settings file must contain a JSON object")
        defaults = cls()
        known = {f: data[f] for f in defaults.to_json() if f in data}
        for key in ("algorithms", "exclude_patterns", "compare_metadata_fields"):
            if key in known:
                value = known[key]
                if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                    raise ValueError(f"{key} must be a list of strings")
                known[key] = tuple(value)
        for key in ("symlink_policy", "database_path", "language"):
            if key in known and not isinstance(known[key], str):
                raise ValueError(f"{key} must be text")
        tolerance = known.get("time_tolerance_ms", 0)
        if isinstance(tolerance, bool) or not isinstance(tolerance, int):
            raise ValueError("time_tolerance_ms must be a whole number")
        return replace(defaults, **known).validated()


class SettingsStore:
    """Loads and saves :class:`Settings`; a broken file falls back to defaults."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or default_config_path()
        self.load_error: str | None = None

    def load(self) -> Settings:
        """Read settings; on error remember it in :attr:`load_error` and use defaults."""
        self.load_error = None
        if not self.path.exists():
            return Settings()
        try:
            return Settings.from_json(json.loads(self.path.read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError) as exc:
            self.load_error = f"settings file ignored: {exc}"
            return Settings()

    def save(self, settings: Settings) -> None:
        """Validate and write settings atomically."""
        valid = settings.validated()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(valid.to_json(), indent=2), encoding="utf-8")
        os.replace(tmp, self.path)
