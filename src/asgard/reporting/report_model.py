"""Format-independent report data.

Every exporter renders the same :class:`Report`, so PDF, JSON and CSV never
disagree. Values are plain JSON types (str, int, float, bool, None, lists and
dicts); formatting for people happens in the exporters.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

DISCLAIMER = (
    "Findings are technical observations. They become forensic evidence only through "
    "a proper acquisition process and expert review."
)

_COMMON_NOTES = (
    "Files were opened read-only. The operating system may still update access times "
    "while reading; use a hardware write blocker, a read-only mount or an image copy "
    "for real evidence.",
    "Modification times can be changed by users and are not proof on their own.",
    "The chain head below anchors this report: store it outside the database. "
    "A later rewrite of the audit log is detected by comparing with it.",
)

_OS_NOTES: dict[str, tuple[str, ...]] = {
    "Windows": (
        "Windows: inode change time (ctime) and group are not available; owner needs "
        "pywin32. Last-access updates on NTFS are often disabled or delayed.",
        "Windows: locked files can fail with FILE_LOCKED; Volume Shadow Copy is not used.",
    ),
    "Linux": (
        "Linux: creation time is available only via statx on file systems that record it. "
        "ctime is the inode change time, not the creation time.",
        "Linux: access time is unreliable under relatime/noatime.",
    ),
}


def platform_notes(os_name: str) -> list[str]:
    """Notes printed in every report for the operating system the run happened on."""
    return [*_COMMON_NOTES, *_OS_NOTES.get(os_name, ())]


@dataclass(frozen=True, slots=True)
class Table:
    """A titled table. ``columns`` holds ``(key, label)`` pairs in display order.

    ``mono`` lists keys shown in a monospace font (paths, hashes). ``wide``
    lists keys that should get most of the page width in the PDF.
    """

    title: str
    columns: Sequence[tuple[str, str]]
    rows: Sequence[Mapping[str, Any]]
    note: str | None = None
    mono: frozenset[str] = frozenset()
    wide: frozenset[str] = frozenset()

    def as_dict(self) -> dict[str, Any]:
        """JSON view: column list and row objects."""
        return {
            "title": self.title,
            "columns": [{"key": k, "label": label} for k, label in self.columns],
            "rows": [{k: row.get(k) for k, _ in self.columns} for row in self.rows],
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class Report:
    """Everything one report says about one analysis run."""

    title: str
    generated_at: str
    generated_by: str
    app_version: str
    run: Mapping[str, Any]
    environment: Mapping[str, Any]
    parameters: Mapping[str, Any]
    summary: Mapping[str, Any]
    findings: Table
    timeline: Table
    chain_head: Mapping[str, Any]
    notes: Sequence[str] = field(default_factory=list)
    extra_tables: Sequence[Table] = field(default_factory=list)
    disclaimer: str = DISCLAIMER

    @property
    def run_id(self) -> str:
        """Identifier of the reported run."""
        return str(self.run["run_id"])

    def as_dict(self) -> dict[str, Any]:
        """Complete, JSON-serialisable view (also the JSON export)."""
        return {
            "report": {
                "title": self.title,
                "generated_at": self.generated_at,
                "generated_by": self.generated_by,
                "app_version": self.app_version,
                "disclaimer": self.disclaimer,
            },
            "run": dict(self.run),
            "environment": dict(self.environment),
            "parameters": dict(self.parameters),
            "summary": dict(self.summary),
            "findings": self.findings.as_dict(),
            "extra_tables": [t.as_dict() for t in self.extra_tables],
            "timeline": self.timeline.as_dict(),
            "chain_head": dict(self.chain_head),
            "notes": list(self.notes),
        }
