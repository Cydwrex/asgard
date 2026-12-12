"""PE parsing and version comparison on generated fixtures (tests/fixtures/pe)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from asgard.core.enums import ChangeType
from asgard.core.errors import FileAccessError
from asgard.modules.version_compare import (
    VersionComparator,
    analyze_pe,
    diff_pe,
    looks_like_pe,
    parse_pe,
)
from asgard.platform import get_platform_adapter

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "pe"


def test_parse_exe_reads_headers_sections_imports_and_version() -> None:
    info = analyze_pe(get_platform_adapter(), str(FIXTURES / "app_v1.exe"))
    assert info.machine == "AMD64"
    assert info.subsystem == "WINDOWS_GUI"
    assert not info.is_dll and not info.has_signature
    assert ".text" in {s.name for s in info.sections}
    assert "kernel32.dll" in info.imports
    assert info.version_info["FileVersion"] == "1.0.0.0"
    assert info.compile_time is None  # built with --no-insert-timestamp
    data = info.as_dict()
    assert data["imports"]["user32.dll"] == ["MessageBoxA"]


def test_parse_dll_exports_and_signed_flag() -> None:
    adapter = get_platform_adapter()
    dll = analyze_pe(adapter, str(FIXTURES / "lib.dll"))
    assert dll.is_dll and dll.exports == ("asgard_add", "asgard_sub")
    assert analyze_pe(adapter, str(FIXTURES / "app_v2_signed.exe")).has_signature


def test_non_pe_and_garbage_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        parse_pe(b"hello")
    with pytest.raises(ValueError):
        parse_pe(b"MZ" + b"\0" * 64)
    fake = tmp_path / "fake.dll"
    fake.write_bytes(b"not a dll")
    with pytest.raises(FileAccessError) as err:
        analyze_pe(get_platform_adapter(), str(fake))
    assert err.value.code == "NOT_PE"
    assert looks_like_pe("x/Setup.EXE") and looks_like_pe("x/a.bin", "application/x-dosexec")
    assert not looks_like_pe("x/readme.txt", "text/plain")


def test_diff_pe_reports_version_sections_and_imports() -> None:
    adapter = get_platform_adapter()
    v1 = analyze_pe(adapter, str(FIXTURES / "app_v1.exe"))
    v2 = analyze_pe(adapter, str(FIXTURES / "app_v2.exe"))
    changes = {c["field"]: c for c in diff_pe(v1, v2)}
    assert changes["version.FileVersion"]["new"] == "1.1.0.0"
    assert changes["version.CompanyName"]["old"] == "Asgard Lab"
    assert any(f.startswith("section ") for f in changes)
    assert diff_pe(v1, v1) == []
    dll = analyze_pe(adapter, str(FIXTURES / "lib.dll"))
    cross = {c["field"]: c for c in diff_pe(v1, dll)}
    assert cross["import user32.dll"] == {"field": "import user32.dll", "old": "present",
                                          "new": None}  # fmt: skip
    assert cross["exports"]["new"] == ["asgard_add", "asgard_sub"]
    assert cross["is_dll"]["new"] is True


def test_version_comparator_end_to_end(tmp_path: Path) -> None:
    old, new = tmp_path / "v1", tmp_path / "v2"
    old.mkdir()
    new.mkdir()
    shutil.copy(FIXTURES / "app_v1.exe", old / "app.exe")
    shutil.copy(FIXTURES / "app_v2.exe", new / "app.exe")
    shutil.copy(FIXTURES / "lib.dll", old / "lib.dll")
    shutil.copy(FIXTURES / "lib.dll", new / "lib.dll")
    (old / "readme.txt").write_text("v1")
    (new / "notes.txt").write_text("new")
    (new / "broken.dll").write_bytes(b"MZ but not really")

    comparator = VersionComparator(get_platform_adapter())
    result = comparator.compare(comparator.scan(str(old)), comparator.scan(str(new)))
    kinds = {i.rel_path: i.change_type for i in result.comparison.items}
    assert kinds["app.exe"] is ChangeType.MODIFIED
    assert kinds["lib.dll"] is ChangeType.UNCHANGED
    assert kinds["readme.txt"] is ChangeType.DELETED
    assert kinds["notes.txt"] is ChangeType.ADDED
    assert set(result.pe_diffs) == {"app.exe"}
    assert set(result.new.pe) == {"app.exe", "lib.dll"}  # broken.dll is not a PE
    assert result.summary()["pe_modified"] == 1
