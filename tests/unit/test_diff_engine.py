"""Snapshot comparison and change classification."""

from __future__ import annotations

from dataclasses import replace

import pytest

from asgard.core.diff_engine import CompareOptions, classify, compare_snapshots
from asgard.core.enums import ChangeType, EntryType, HashAlgorithm, ReadStatus
from asgard.core.models import FileMetadata, FileRecord

S256, S512 = HashAlgorithm.SHA256, HashAlgorithm.SHA512


def meta(**overrides: object) -> FileMetadata:
    base = FileMetadata(
        size=5, mtime_ns=1_000, atime_ns=2_000, ctime_ns=3_000, birthtime_ns=500,
        mode=0o644, uid=1000, gid=1000, owner="ana", group="lab", readonly=False,
    )  # fmt: skip
    return replace(base, **overrides)  # type: ignore[arg-type]


def rec(path: str = "f.txt", content: str = "a", **meta_overrides: object) -> FileRecord:
    return FileRecord(
        path, EntryType.FILE, ReadStatus.OK, meta(**meta_overrides),
        {S256: content * 64, S512: content * 128},
    )  # fmt: skip


def test_added_and_deleted() -> None:
    assert classify(None, rec()).change_type is ChangeType.ADDED
    assert classify(rec(), None).change_type is ChangeType.DELETED


def test_unchanged_ignores_access_time_by_default() -> None:
    item = classify(rec(), rec(atime_ns=9_999_999))
    assert item.change_type is ChangeType.UNCHANGED


def test_content_change_is_modified_with_size_and_metadata_details() -> None:
    item = classify(rec(), rec(content="b", size=9, mtime_ns=5_000))
    assert item.change_type is ChangeType.MODIFIED
    assert item.changed_field_names == ("content_sha256", "content_sha512", "size", "mtime_ns")


def test_metadata_only_change() -> None:
    item = classify(rec(), rec(mode=0o600, owner="root"))
    assert item.change_type is ChangeType.METADATA_CHANGED
    assert set(item.changed_field_names) == {"mode", "owner"}


def test_unsupported_fields_are_skipped_not_reported_as_changes() -> None:
    windows_like = rec(mode=None, uid=None, gid=None, group=None)
    item = classify(rec(), windows_like)
    assert item.change_type is ChangeType.UNCHANGED
    assert set(item.skipped_fields) == {"mode", "uid", "gid", "group"}


def test_time_tolerance() -> None:
    coarse = CompareOptions(time_tolerance_ns=2_000_000_000)
    assert classify(rec(), rec(mtime_ns=1_500_000_000), coarse).change_type is ChangeType.UNCHANGED
    assert classify(rec(), rec(mtime_ns=1_500_000_000)).change_type is ChangeType.METADATA_CHANGED


def test_optional_fields_can_be_enabled() -> None:
    opts = CompareOptions(metadata_fields=("birthtime_ns",))
    assert classify(rec(), rec(birthtime_ns=1), opts).change_type is ChangeType.METADATA_CHANGED
    with pytest.raises(ValueError):
        CompareOptions(metadata_fields=("colour",))


def test_unreadable_side_is_error_never_unchanged() -> None:
    broken = FileRecord("f.txt", EntryType.FILE, ReadStatus.ERROR, meta(),
                        error_code="PERMISSION_DENIED")  # fmt: skip
    item = classify(rec(), broken)
    assert item.change_type is ChangeType.ERROR
    assert "current scan" in (item.reason or "") and "PERMISSION_DENIED" in (item.reason or "")
    assert classify(broken, broken).change_type is ChangeType.ERROR


def test_entry_type_change() -> None:
    folder = FileRecord("f.txt", EntryType.DIRECTORY, ReadStatus.OK, meta())
    item = classify(rec(), folder)
    assert item.change_type is ChangeType.MODIFIED
    assert item.changed_field_names == ("entry_type",)


def test_symlink_target_change() -> None:
    old = FileRecord("l", EntryType.SYMLINK, ReadStatus.OK, meta(), symlink_target="/a")
    new = replace(old, symlink_target="/b")
    assert classify(old, new).change_type is ChangeType.MODIFIED
    assert classify(old, old).change_type is ChangeType.UNCHANGED


def test_no_common_algorithm_is_error() -> None:
    only256 = replace(rec(), hashes={S256: "a" * 64})
    only512 = replace(rec(), hashes={S512: "a" * 128})
    item = classify(only256, only512)
    assert item.change_type is ChangeType.ERROR
    assert "no common hash" in (item.reason or "")


def test_shared_algorithm_is_enough() -> None:
    both = rec()
    only256 = replace(rec(), hashes={S256: "a" * 64})
    assert classify(both, only256).change_type is ChangeType.UNCHANGED


def test_compare_snapshots_counts_every_category() -> None:
    old = [rec("same"), rec("edit"), rec("meta"), rec("gone")]
    new = [rec("same"), rec("edit", content="z"), rec("meta", mode=0o700), rec("new")]
    result = compare_snapshots(old, new)
    assert [i.rel_path for i in result.items] == ["edit", "gone", "meta", "new", "same"]
    assert result.counts[ChangeType.ADDED] == 1
    assert result.counts[ChangeType.DELETED] == 1
    assert result.counts[ChangeType.MODIFIED] == 1
    assert result.counts[ChangeType.METADATA_CHANGED] == 1
    assert result.counts[ChangeType.UNCHANGED] == 1
    assert result.counts[ChangeType.ERROR] == 0
    assert result.has_differences


def test_files_under_unlistable_directory_are_unknown_not_deleted() -> None:
    old = [FileRecord("sub", EntryType.DIRECTORY, ReadStatus.OK, meta()), rec("sub/a.txt")]
    new = [
        FileRecord("sub", EntryType.DIRECTORY, ReadStatus.OK, meta()),
        FileRecord("sub/", EntryType.DIRECTORY, ReadStatus.ERROR, error_code="PERMISSION_DENIED"),
    ]
    by_path = {i.rel_path: i for i in compare_snapshots(old, new).items}
    assert by_path["sub/a.txt"].change_type is ChangeType.ERROR
    assert "not listable" in (by_path["sub/a.txt"].reason or "")
    assert by_path["sub/"].change_type is ChangeType.ERROR


def test_change_item_json() -> None:
    item = classify(rec(), rec(mode=0o600))
    data = item.to_json()
    assert data["changes"] == [{"field": "mode", "old": 0o644, "new": 0o600}]
    assert data["reason"] is None
