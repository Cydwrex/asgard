"""Regression tests for the bugs and weaknesses fixed in 0.3.1."""

from __future__ import annotations

import json
import os
import struct
import sys
from pathlib import Path
from typing import BinaryIO

import pytest

from asgard.config.settings import SettingsStore
from asgard.core.canonical import canonical_json, hash_mapping
from asgard.core.diff_engine import classify
from asgard.core.enums import ChangeType, EntryType, HashAlgorithm, ReadStatus
from asgard.core.errors import NotRegularFileError
from asgard.core.models import FileRecord
from asgard.core.text import has_unsafe_text, restore_bytes, safe_text, safe_value
from asgard.core.walker import error_code_for, index_by_path, scan_tree
from asgard.modules.version_compare.pe_analyzer import diff_pe, parse_pe
from asgard.platform import get_platform_adapter
from asgard.platform.base import basic_open_readonly
from asgard.services.report_service import _publish

PE_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "pe"
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file system feature")


# --- names that are not valid Unicode ------------------------------------------------


def test_safe_text_escapes_lone_surrogates_only() -> None:
    raw = "a\udcff\udcfe b.txt"  # bytes 0xff 0xfe that were not UTF-8
    assert has_unsafe_text(raw)
    assert safe_text(raw) == "a\\xff\\xfe b.txt"
    assert safe_text("\ud800x") == "\\ud800x"
    assert safe_text("ılık şğüöç.txt") == "ılık şğüöç.txt"
    assert restore_bytes(safe_text(raw)) == raw
    assert safe_value({"k\udcff": ["v\udcff", ("t\udcff",)]}) == {
        "k\\xff": ["v\\xff", ("t\\xff",)]
    }


def test_canonical_json_is_unchanged_for_valid_text() -> None:
    value = {"path": "ılık/çay.txt", "n": 1}
    assert canonical_json(value) == '{"n":1,"path":"ılık/çay.txt"}'
    assert hash_mapping({"path": "a\udcff"}) == hash_mapping({"path": "a\\xff"})


# --- safe open ---------------------------------------------------------------------------


@posix_only
def test_open_refuses_links_and_fifos(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_bytes(b"secret")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(NotRegularFileError):
        basic_open_readonly(str(link))
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(NotRegularFileError):  # must not block
        basic_open_readonly(str(fifo))
    assert error_code_for(NotRegularFileError(22, "x")) == "NOT_A_REGULAR_FILE"
    with basic_open_readonly(str(target)) as stream:
        assert stream.read() == b"secret"


class _SwappingAdapter:
    """Replaces one file with another file between listing and opening."""

    def __init__(self, name: str) -> None:
        self._real = get_platform_adapter()
        self._name = name

    def read_metadata(self, path: str, st: os.stat_result):  # type: ignore[no-untyped-def]
        return self._real.read_metadata(path, st)

    def open_readonly(self, path: str) -> BinaryIO:
        if os.path.basename(path) == self._name:
            replacement = path + ".new"
            with open(replacement, "wb") as fh:
                fh.write(b"alpha")  # same size and content, but another file
            os.replace(replacement, path)
        return self._real.open_readonly(path)


def test_file_replaced_after_listing_is_not_trusted(sample_tree: Path) -> None:
    records, _summary = scan_tree(sample_tree, _SwappingAdapter("a.txt"))  # type: ignore[arg-type]
    rec = index_by_path(records)["a.txt"]
    assert rec.read_status is ReadStatus.ERROR
    assert rec.error_code == "CHANGED_DURING_READ"
    assert not rec.hashes


# --- damaged PE files -------------------------------------------------------------------


def _optional_header(data: bytes) -> int:
    return struct.unpack_from("<I", data, 0x3C)[0] + 24


def test_pe_with_short_data_directory_is_reported_not_crashing() -> None:
    data = bytearray((PE_DIR / "app_v1.exe").read_bytes())
    opt = _optional_header(data)
    magic = struct.unpack_from("<H", data, opt)[0]
    count_at = opt + (108 if magic == 0x20B else 92)
    struct.pack_into("<I", data, count_at, 2)  # fewer directories than the security entry
    try:
        info = parse_pe(bytes(data))
    except ValueError:
        return  # reported as damaged: fine
    assert info.has_signature is False


def test_parse_pe_turns_any_parser_failure_into_value_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asgard.modules.version_compare.pe_analyzer as pa

    def broken(_pe: object, _data: bytes) -> None:
        raise IndexError("list index out of range")

    monkeypatch.setattr(pa, "_pe_info", broken)
    with pytest.raises(ValueError, match="damaged PE file"):
        parse_pe((PE_DIR / "app_v1.exe").read_bytes())


def _rename_section(data: bytearray, index: int, name: bytes) -> None:
    opt = _optional_header(data)
    opt_size = struct.unpack_from("<H", data, opt - 4)[0]
    table = opt + opt_size
    data[table + 40 * index : table + 40 * index + 8] = name.ljust(8, b"\0")


def test_repeated_section_names_are_all_compared() -> None:
    old = bytearray((PE_DIR / "app_v1.exe").read_bytes())
    _rename_section(old, 1, b".text")  # .data becomes a second ".text"
    new = bytearray(old)
    pe_old = parse_pe(bytes(old))
    second = pe_old.sections[1]
    assert [s.name for s in pe_old.sections[:2]] == [".text", ".text#2"]
    start = 7168  # raw data of the second section in this fixture
    new[start] ^= 0xFF
    changes = diff_pe(pe_old, parse_pe(bytes(new)))
    assert any(c["field"] == f"section {second.name}" for c in changes)


# --- comparison without hashes -------------------------------------------------------


def test_file_without_hash_on_one_side_is_never_unchanged() -> None:
    old = FileRecord("a.txt", EntryType.FILE, ReadStatus.OK, hashes={})
    new = FileRecord("a.txt", EntryType.FILE, ReadStatus.OK, hashes={HashAlgorithm.SHA256: "0"})
    assert classify(old, new).change_type is ChangeType.ERROR


# --- settings file ------------------------------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        '{"database_path": 5}',
        "[1, 2]",
        '{"exclude_patterns": [1]}',
        '{"algorithms": "sha256"}',
        '{"time_tolerance_ms": "10"}',
        '{"language": ["tr"]}',
    ],
)
def test_wrongly_typed_settings_fall_back_to_defaults(tmp_path: Path, content: str) -> None:
    path = tmp_path / "settings.json"
    path.write_text(content, encoding="utf-8")
    store = SettingsStore(path)
    settings = store.load()
    assert store.load_error is not None
    assert settings.language == "en"
    json.loads(content)  # the file itself was valid JSON


# --- report files -------------------------------------------------------------------


def test_publish_never_replaces_an_existing_report(tmp_path: Path) -> None:
    existing = tmp_path / "report.pdf"
    existing.write_bytes(b"old")
    partial = tmp_path / "x.partial"
    partial.write_bytes(b"new")
    final = _publish(str(partial), str(tmp_path), "report.pdf")
    assert existing.read_bytes() == b"old"
    assert Path(final).name == "report-2.pdf"
    assert Path(final).read_bytes() == b"new"
    assert not partial.exists()
