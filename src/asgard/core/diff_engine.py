"""Compare two snapshots (lists of :class:`FileRecord`) and classify every path.

Classification rules, applied per path:

1. Only in the new snapshot -> ``ADDED``; only in the old one -> ``DELETED``.
   Exception: if the path lies under a directory that could not be listed on
   the side where it is missing, its state is unknown -> ``ERROR``.
2. Either side has ``read_status == ERROR`` -> ``ERROR`` (an unreadable file is
   never reported as unchanged).
3. Entry type changed (file <-> directory <-> symlink) -> ``MODIFIED``.
4. Files: hashes of the algorithms both sides share differ -> ``MODIFIED``.
   No shared algorithm -> ``ERROR``. Symlinks: different target -> ``MODIFIED``.
5. Otherwise, if any compared metadata field differs -> ``METADATA_CHANGED``.
6. Otherwise -> ``UNCHANGED``.

A metadata field that is ``None`` on either side (unsupported on that
platform) is not compared, so moving between platforms does not produce
false "metadata changed" results; it is listed in ``ChangeItem.skipped_fields``.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from asgard.core.enums import ChangeType, EntryType, ReadStatus
from asgard.core.models import FileRecord

DEFAULT_METADATA_FIELDS: tuple[str, ...] = (
    "mtime_ns",
    "mode",
    "uid",
    "gid",
    "owner",
    "group",
    "readonly",
)
"""Fields compared by default. ``atime_ns`` is excluded (reading changes it);
``ctime_ns``/``birthtime_ns`` can be enabled explicitly."""

ALL_METADATA_FIELDS: tuple[str, ...] = (
    "mtime_ns", "atime_ns", "ctime_ns", "birthtime_ns",
    "mode", "uid", "gid", "owner", "group", "readonly",
)  # fmt: skip

_TIME_FIELDS = frozenset({"mtime_ns", "atime_ns", "ctime_ns", "birthtime_ns"})


@dataclass(frozen=True, slots=True)
class CompareOptions:
    """Which metadata to compare and how strictly.

    ``time_tolerance_ns`` absorbs coarse file systems (FAT/exFAT store
    modification time in 2-second steps).
    """

    metadata_fields: tuple[str, ...] = DEFAULT_METADATA_FIELDS
    time_tolerance_ns: int = 0

    def __post_init__(self) -> None:
        unknown = set(self.metadata_fields) - set(ALL_METADATA_FIELDS)
        if unknown:
            raise ValueError(f"unknown metadata fields: {sorted(unknown)}")
        if self.time_tolerance_ns < 0:
            raise ValueError("time_tolerance_ns must be >= 0")


@dataclass(frozen=True, slots=True)
class FieldChange:
    """One differing value."""

    name: str
    old: Any
    new: Any


@dataclass(frozen=True, slots=True)
class ChangeItem:
    """Result for one path."""

    rel_path: str
    change_type: ChangeType
    old: FileRecord | None
    new: FileRecord | None
    changes: tuple[FieldChange, ...] = ()
    skipped_fields: tuple[str, ...] = ()
    reason: str | None = None

    @property
    def changed_field_names(self) -> tuple[str, ...]:
        """Names of the differing fields, e.g. ``("content", "size")``."""
        return tuple(c.name for c in self.changes)

    def to_json(self) -> dict[str, Any]:
        """Serialisable details stored in ``change_items.changed_fields_json``."""
        return {
            "changes": [{"field": c.name, "old": c.old, "new": c.new} for c in self.changes],
            "skipped_fields": list(self.skipped_fields),
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class ComparisonResult:
    """All change items, sorted by path, plus counts per category."""

    items: tuple[ChangeItem, ...]
    counts: dict[ChangeType, int] = field(default_factory=dict)

    def of_type(self, change_type: ChangeType) -> list[ChangeItem]:
        """Items of one category."""
        return [i for i in self.items if i.change_type is change_type]

    @property
    def has_differences(self) -> bool:
        """True if anything other than UNCHANGED was found."""
        return any(i.change_type is not ChangeType.UNCHANGED for i in self.items)


def _unlisted_dirs(records: Iterable[FileRecord]) -> tuple[str, ...]:
    """Directory prefixes (``"a/b/"``) whose contents could not be listed."""
    return tuple(
        r.rel_path
        for r in records
        if r.rel_path.endswith("/") and r.read_status is ReadStatus.ERROR
    )


def _under(path: str, prefixes: tuple[str, ...]) -> str | None:
    for prefix in prefixes:
        if path.startswith(prefix):
            return prefix
    return None


def _meta_value(record: FileRecord, name: str) -> Any:
    return None if record.metadata is None else getattr(record.metadata, name)


def _compare_metadata(
    old: FileRecord, new: FileRecord, options: CompareOptions
) -> tuple[list[FieldChange], list[str]]:
    changes: list[FieldChange] = []
    skipped: list[str] = []
    for name in options.metadata_fields:
        a, b = _meta_value(old, name), _meta_value(new, name)
        if a is None or b is None:
            if a is not None or b is not None:
                skipped.append(name)
            continue
        if name in _TIME_FIELDS:
            if abs(int(a) - int(b)) > options.time_tolerance_ns:
                changes.append(FieldChange(name, a, b))
        elif a != b:
            changes.append(FieldChange(name, a, b))
    return changes, skipped


def classify(
    old: FileRecord | None, new: FileRecord | None, options: CompareOptions | None = None
) -> ChangeItem:
    """Classify a single path (both records must have the same ``rel_path``)."""
    opts = options or CompareOptions()
    if old is None and new is None:
        raise ValueError("at least one record is required")
    path = (new or old).rel_path  # type: ignore[union-attr]
    if old is None:
        return ChangeItem(path, ChangeType.ADDED, None, new)
    if new is None:
        return ChangeItem(path, ChangeType.DELETED, old, None)

    if old.read_status is ReadStatus.ERROR or new.read_status is ReadStatus.ERROR:
        side = "baseline" if old.read_status is ReadStatus.ERROR else "current scan"
        if old.read_status is ReadStatus.ERROR and new.read_status is ReadStatus.ERROR:
            side = "both scans"
        code = (old if old.read_status is ReadStatus.ERROR else new).error_code
        return ChangeItem(
            path, ChangeType.ERROR, old, new, reason=f"unreadable in {side} ({code})"
        )

    if old.entry_type is not new.entry_type:
        change = FieldChange("entry_type", old.entry_type.value, new.entry_type.value)
        return ChangeItem(path, ChangeType.MODIFIED, old, new, (change,))

    content: list[FieldChange] = []
    if old.entry_type is EntryType.FILE and old.read_status is ReadStatus.OK:
        shared = sorted(set(old.hashes) & set(new.hashes), key=lambda a: a.value)
        if not shared and (old.hashes or new.hashes):
            # Without a hash on both sides the content cannot be compared; never
            # call such a file unchanged.
            return ChangeItem(
                path, ChangeType.ERROR, old, new,
                reason="no common hash algorithm between the two scans",
            )  # fmt: skip
        for algo in shared:
            if old.hashes[algo] != new.hashes[algo]:
                content.append(FieldChange(f"content_{algo.value}", old.hashes[algo],
                                           new.hashes[algo]))  # fmt: skip
        old_size = _meta_value(old, "size")
        new_size = _meta_value(new, "size")
        if old_size != new_size:
            content.append(FieldChange("size", old_size, new_size))
    elif old.entry_type is EntryType.SYMLINK and old.symlink_target != new.symlink_target:
        content.append(FieldChange("symlink_target", old.symlink_target, new.symlink_target))

    meta_changes, skipped = _compare_metadata(old, new, opts)
    if content:
        return ChangeItem(
            path, ChangeType.MODIFIED, old, new, tuple(content + meta_changes), tuple(skipped)
        )
    if meta_changes:
        return ChangeItem(
            path, ChangeType.METADATA_CHANGED, old, new, tuple(meta_changes), tuple(skipped)
        )
    return ChangeItem(path, ChangeType.UNCHANGED, old, new, (), tuple(skipped))


def compare_snapshots(
    old_records: Iterable[FileRecord],
    new_records: Iterable[FileRecord],
    options: CompareOptions | None = None,
) -> ComparisonResult:
    """Compare two snapshots path by path."""
    old_list, new_list = list(old_records), list(new_records)
    old_map = {r.rel_path: r for r in old_list}
    new_map = {r.rel_path: r for r in new_list}
    old_unlisted, new_unlisted = _unlisted_dirs(old_list), _unlisted_dirs(new_list)

    items: list[ChangeItem] = []
    for path in sorted(old_map.keys() | new_map.keys()):
        old, new = old_map.get(path), new_map.get(path)
        unknown: str | None = None
        if path.endswith("/"):  # marker record for an unlistable directory
            unknown = "directory could not be listed"
        elif new is None and (prefix := _under(path, new_unlisted)):
            unknown = f"parent directory {prefix} not listable in current scan"
        elif old is None and (prefix := _under(path, old_unlisted)):
            unknown = f"parent directory {prefix} not listable in baseline"
        if unknown is not None:
            items.append(ChangeItem(path, ChangeType.ERROR, old, new, reason=unknown))
        else:
            items.append(classify(old, new, options))

    counts = Counter(i.change_type for i in items)
    return ComparisonResult(tuple(items), {t: counts.get(t, 0) for t in ChangeType})
