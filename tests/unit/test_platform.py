"""Platform adapters. The Windows adapter is exercised with simulated stat results."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from asgard.platform import get_platform_adapter
from asgard.platform.windows import FILE_ATTRIBUTE_READONLY, WindowsAdapter

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")


@linux_only
def test_linux_metadata(tmp_path: Path) -> None:
    from asgard.platform.linux import LinuxAdapter

    target = tmp_path / "f.txt"
    target.write_text("x")
    os.chmod(target, 0o640)
    st = os.lstat(target)
    meta = LinuxAdapter().read_metadata(str(target), st)
    assert meta.size == 1
    assert meta.mode == 0o640
    assert meta.uid == st.st_uid and meta.gid == st.st_gid
    assert meta.owner  # resolved via pwd
    assert meta.ctime_ns == st.st_ctime_ns
    assert "ctime_ns" in meta.notes  # inode-change-time caveat is always attached
    # Creation time is either present or explicitly marked unsupported, never silently missing.
    assert (meta.birthtime_ns is not None) != ("birthtime_ns" in meta.unsupported)


@linux_only
def test_linux_readonly_flag(tmp_path: Path) -> None:
    from asgard.platform.linux import LinuxAdapter

    target = tmp_path / "ro.txt"
    target.write_text("x")
    os.chmod(target, stat.S_IRUSR)
    assert LinuxAdapter().read_metadata(str(target), os.lstat(target)).readonly is True


@linux_only
def test_linux_open_readonly_rejects_writes(tmp_path: Path) -> None:
    from asgard.platform.linux import LinuxAdapter

    target = tmp_path / "f.bin"
    target.write_bytes(b"abc")
    with LinuxAdapter().open_readonly(str(target)) as stream:
        assert stream.read() == b"abc"
        with pytest.raises(OSError):
            stream.write(b"x")
    assert target.read_bytes() == b"abc"


def _fake_windows_stat(**overrides: Any) -> os.stat_result:
    values: dict[str, Any] = {
        "st_size": 10,
        "st_mtime_ns": 2_000,
        "st_atime_ns": 3_000,
        "st_birthtime_ns": 1_000,
        "st_file_attributes": FILE_ATTRIBUTE_READONLY,
    }
    values.update(overrides)
    return cast(os.stat_result, SimpleNamespace(**values))


def test_windows_adapter_maps_fields() -> None:
    adapter = WindowsAdapter(owner_lookup=lambda _p: "LAB\\analyst")
    meta = adapter.read_metadata("C:\\x.dll", _fake_windows_stat())
    assert meta.birthtime_ns == 1_000
    assert meta.readonly is True
    assert meta.owner == "LAB\\analyst"
    assert meta.ctime_ns is None and meta.mode is None and meta.uid is None
    assert set(meta.unsupported) == {"ctime_ns", "mode", "uid", "gid", "group"}


def test_windows_adapter_without_pywin32_marks_owner_unsupported() -> None:
    adapter = WindowsAdapter(owner_lookup=lambda _p: None)
    meta = adapter.read_metadata("C:\\x.dll", _fake_windows_stat(st_file_attributes=0))
    assert meta.readonly is False
    assert "owner" in meta.unsupported
    assert "pywin32" in meta.notes["owner"]


def test_get_platform_adapter_matches_os() -> None:
    expected = "windows" if sys.platform == "win32" else "linux"
    assert get_platform_adapter().name == expected
