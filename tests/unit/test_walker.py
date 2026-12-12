"""Read-only tree walker."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import BinaryIO

import pytest

from asgard.core.enums import EntryType, HashAlgorithm, ReadStatus, SymlinkPolicy
from asgard.core.errors import FileAccessError, OperationCancelledError
from asgard.core.models import FileMetadata
from asgard.core.progress import CancellationToken, ProgressEvent
from asgard.core.walker import ScanOptions, TreeScanner, error_code_for, index_by_path, scan_tree
from asgard.platform import get_platform_adapter

needs_symlinks = pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs extra privileges on Windows"
)


def test_scan_records_every_entry_in_sorted_order(sample_tree: Path) -> None:
    records, summary = scan_tree(sample_tree, get_platform_adapter())
    assert [r.rel_path for r in records] == [
        "a.txt", "b.bin", "empty.txt", "sub",
        "sub/c.txt", "sub/deeper", "sub/deeper/d.txt",
    ]  # fmt: skip
    assert summary.files == 5
    assert summary.directories == 2
    assert summary.errors == 0
    assert all(r.is_ok for r in records)


def test_hashes_and_metadata_are_correct(sample_tree: Path) -> None:
    records = index_by_path(scan_tree(sample_tree, get_platform_adapter())[0])
    data = (sample_tree / "b.bin").read_bytes()
    rec = records["b.bin"]
    assert rec.entry_type is EntryType.FILE
    assert rec.hashes[HashAlgorithm.SHA256] == hashlib.sha256(data).hexdigest()
    assert rec.hashes[HashAlgorithm.SHA512] == hashlib.sha512(data).hexdigest()
    assert rec.metadata is not None and rec.metadata.size == len(data)
    assert records["sub"].hashes == {}  # directories are not hashed


def test_single_algorithm_option(sample_tree: Path) -> None:
    options = ScanOptions(algorithms=(HashAlgorithm.SHA256,))
    rec = index_by_path(scan_tree(sample_tree, get_platform_adapter(), options)[0])["a.txt"]
    assert set(rec.hashes) == {HashAlgorithm.SHA256}


def test_scan_does_not_modify_files(sample_tree: Path) -> None:
    target = sample_tree / "a.txt"
    before = os.stat(target)
    scan_tree(sample_tree, get_platform_adapter())
    after = os.stat(target)
    assert target.read_bytes() == b"alpha"
    assert after.st_mtime_ns == before.st_mtime_ns
    assert after.st_size == before.st_size


def test_single_file_root(sample_tree: Path) -> None:
    records, summary = scan_tree(sample_tree / "a.txt", get_platform_adapter())
    assert [r.rel_path for r in records] == ["a.txt"]
    assert summary.files == 1


def test_missing_root_raises(tmp_path: Path) -> None:
    with pytest.raises(FileAccessError) as info:
        scan_tree(tmp_path / "nope", get_platform_adapter())
    assert info.value.code == "VANISHED"


def test_exclude_patterns_skip_files_and_whole_directories(sample_tree: Path) -> None:
    options = ScanOptions(exclude_patterns=("*.bin", "deeper"))
    paths = [r.rel_path for r in scan_tree(sample_tree, get_platform_adapter(), options)[0]]
    assert "b.bin" not in paths
    assert not any(p.startswith("sub/deeper") for p in paths)
    assert "sub/c.txt" in paths


@needs_symlinks
def test_symlinks_are_recorded_not_followed(sample_tree: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside the tree")
    os.symlink(outside, sample_tree / "link_dir")
    os.symlink(sample_tree, sample_tree / "sub" / "loop")  # would loop if followed
    records = index_by_path(scan_tree(sample_tree, get_platform_adapter())[0])
    link = records["link_dir"]
    assert link.entry_type is EntryType.SYMLINK
    assert link.read_status is ReadStatus.OK
    assert link.symlink_target == str(outside)
    assert not any("secret" in p for p in records)
    assert records["sub/loop"].entry_type is EntryType.SYMLINK


@needs_symlinks
def test_symlink_skip_policy_is_reported_not_hidden(sample_tree: Path) -> None:
    os.symlink(sample_tree / "a.txt", sample_tree / "alias")
    options = ScanOptions(symlink_policy=SymlinkPolicy.SKIP)
    records, summary = scan_tree(sample_tree, get_platform_adapter(), options)
    alias = index_by_path(records)["alias"]
    assert alias.read_status is ReadStatus.SKIPPED_SYMLINK
    assert alias.symlink_target is None
    assert summary.skipped == 1


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX only")
def test_fifo_is_never_opened(sample_tree: Path) -> None:
    os.mkfifo(sample_tree / "pipe")  # opening it for reading would block forever
    rec = index_by_path(scan_tree(sample_tree, get_platform_adapter())[0])["pipe"]
    assert rec.entry_type is EntryType.OTHER
    assert rec.read_status is ReadStatus.SKIPPED_SPECIAL


class _DenyingAdapter:
    """Delegates to the real adapter but refuses to open one file."""

    def __init__(self, denied_name: str) -> None:
        self._real = get_platform_adapter()
        self._denied = denied_name
        self.name = self._real.name

    def read_metadata(self, path: str, st: os.stat_result) -> FileMetadata:
        return self._real.read_metadata(path, st)

    def open_readonly(self, path: str) -> BinaryIO:
        if os.path.basename(path) == self._denied:
            raise PermissionError(13, "Permission denied", path)
        return self._real.open_readonly(path)


def test_unreadable_file_is_an_error_not_a_success(sample_tree: Path) -> None:
    records, summary = scan_tree(sample_tree, _DenyingAdapter("c.txt"))
    rec = index_by_path(records)["sub/c.txt"]
    assert rec.read_status is ReadStatus.ERROR
    assert rec.error_code == "PERMISSION_DENIED"
    assert rec.hashes == {}
    assert not rec.is_ok
    assert summary.errors == 1
    assert summary.files == 4  # the failed file is not counted as scanned


def test_unlistable_directory_is_reported(
    sample_tree: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_scandir = os.scandir
    blocked = str(sample_tree / "sub")

    def fake_scandir(path: str) -> object:
        if os.fspath(path) == blocked:
            raise PermissionError(13, "Permission denied", path)
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)
    records = index_by_path(scan_tree(sample_tree, get_platform_adapter())[0])
    assert records["sub/"].read_status is ReadStatus.ERROR
    assert records["sub/"].error_code == "PERMISSION_DENIED"
    assert "sub/c.txt" not in records


class _GrowingAdapter(_DenyingAdapter):
    """Appends to the file after it has been opened, simulating concurrent writes."""

    def open_readonly(self, path: str) -> BinaryIO:
        stream = self._real.open_readonly(path)
        if os.path.basename(path) == self._denied:
            with open(path, "ab") as writer:
                writer.write(b" more data")
        return stream


def test_file_changed_during_read_is_flagged(sample_tree: Path) -> None:
    rec = index_by_path(scan_tree(sample_tree, _GrowingAdapter("a.txt"))[0])["a.txt"]
    assert rec.read_status is ReadStatus.ERROR
    assert rec.error_code == "CHANGED_DURING_READ"
    assert rec.hashes == {}


def test_cancellation(sample_tree: Path) -> None:
    token = CancellationToken()
    scanner = TreeScanner(get_platform_adapter(), cancel=token)
    iterator = scanner.scan(sample_tree)
    next(iterator)
    token.cancel()
    with pytest.raises(OperationCancelledError):
        list(iterator)


def test_progress_events(sample_tree: Path) -> None:
    events: list[ProgressEvent] = []
    scan_tree(sample_tree, get_platform_adapter(), progress=events.append)
    assert [e.entries_done for e in events] == list(range(1, 8))
    assert events[-1].bytes_done == 5 + 4096 + 7 + 5


def test_error_codes() -> None:
    assert error_code_for(PermissionError(13, "x")) == "PERMISSION_DENIED"
    assert error_code_for(FileNotFoundError(2, "x")) == "VANISHED"
    locked = OSError(13, "x")
    locked.winerror = 32  # type: ignore[attr-defined]
    assert error_code_for(locked) == "FILE_LOCKED"
    assert error_code_for(OSError(5, "x")) == "OS_EIO"
