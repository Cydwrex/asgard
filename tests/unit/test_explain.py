"""Plain-language explanations of results (gui/explain.py)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from asgard.core.diff_engine import ChangeItem, FieldChange
from asgard.core.enums import ChangeType, EntryType, HashAlgorithm, ReadStatus
from asgard.core.models import FileMetadata, FileRecord
from asgard.gui import explain, i18n

NS = 1_000_000_000


@pytest.fixture(autouse=True)
def english() -> Iterator[None]:
    i18n.set_language("en")
    yield
    i18n.set_language("en")


def _record(path: str = "a.txt", size: int = 10, mtime: int = 0, **kw: object) -> FileRecord:
    meta = FileMetadata(size=size, mtime_ns=mtime, atime_ns=None, ctime_ns=None,
                        birthtime_ns=None, mode=0o100644, uid=None, gid=None,
                        owner=None, group=None, readonly=None)  # fmt: skip
    values: dict[str, object] = {
        "rel_path": path,
        "entry_type": EntryType.FILE,
        "read_status": ReadStatus.OK,
        "metadata": meta,
        "hashes": {HashAlgorithm.SHA256: "a" * 64},
    }
    values.update(kw)
    return FileRecord(**values)  # type: ignore[arg-type]


def test_values_are_human_readable() -> None:
    assert explain.human_size(512) == "512 bytes"
    assert explain.human_size(1536) == "1,536 bytes (1.5 KiB)"
    assert explain.size_delta(1000, 1300) == "+300 bytes"
    assert explain.size_delta(1300, 1000) == "−300 bytes"
    assert explain.ns_to_text(0) == "1970-01-01 00:00:00 UTC"
    assert explain.time_shift(0, (2 * 3600 + 5 * 60) * NS) == "(2 h 5 min later)"
    assert explain.time_shift(40 * NS, 0) == "(40 s earlier)"
    assert explain.mode_text(0o100644) == "rw-r--r-- (644)"


def test_field_changes_show_before_after_and_difference() -> None:
    line = explain.describe_field_change(FieldChange("size", 100, 130))
    assert line == "Size: 100 bytes → 130 bytes (+30 bytes)"
    line = explain.describe_field_change(FieldChange("mtime_ns", 0, 3600 * NS))
    assert "Modified time: 1970-01-01 00:00:00 UTC → 1970-01-01 01:00:00 UTC" in line
    assert line.endswith("(1 h 0 min later)")
    line = explain.describe_field_change(FieldChange("mode", 0o100644, 0o100666))
    assert line == "Permissions: rw-r--r-- (644) → rw-rw-rw- (666)"


def test_summaries_for_every_change_type() -> None:
    old, new = _record(size=10), _record(size=12, hashes={HashAlgorithm.SHA256: "b" * 64})
    changes = (FieldChange("content_sha256", "a" * 64, "b" * 64), FieldChange("size", 10, 12))
    modified = ChangeItem("a.txt", ChangeType.MODIFIED, old, new, changes)
    assert explain.change_summary(modified) == "Content changed and the size changed by +2 bytes."
    assert "one-character" in explain.change_meaning(modified)

    added = ChangeItem("a.txt", ChangeType.ADDED, None, new)
    assert explain.change_summary(added) == "New file: it was not in the baseline."
    assert "Size: 12 bytes" in explain.change_lines(added)

    deleted = ChangeItem("a.txt", ChangeType.DELETED, old, None)
    assert "Missing file" in explain.change_summary(deleted)
    assert "renamed" in explain.change_meaning(deleted)

    meta = ChangeItem("a.txt", ChangeType.METADATA_CHANGED, old, old,
                      (FieldChange("mtime_ns", 0, NS),))  # fmt: skip
    assert explain.change_summary(meta) == (
        "Content identical; only details changed: Modified time."
    )


def test_unreadable_entries_get_a_cause() -> None:
    broken = _record(read_status=ReadStatus.ERROR, error_code="OS_EACCES", hashes={})
    item = ChangeItem("a.txt", ChangeType.ERROR, _record(), broken,
                      reason="unreadable in current scan (OS_EACCES)")  # fmt: skip
    text = explain.change_summary(item)
    assert "in the current scan" in text and "permission denied" in text
    assert "[OS_EACCES]" in text
    parent = ChangeItem("d e/x.txt", ChangeType.ERROR, _record(), None,
                        reason="parent directory d e/ not listable in current scan")  # fmt: skip
    assert "d e/" in explain.change_summary(parent)


def test_pe_changes_are_explained() -> None:
    assert (
        explain.pe_change_line({"field": "version.FileVersion", "old": "1.0", "new": "1.1"})
        == "Version resource FileVersion: 1.0 → 1.1"
    )
    assert explain.pe_change_line({"field": "section .text", "old": None, "new": "present"}) == (
        "Section .text was added."
    )
    line = explain.pe_change_line({"field": "import ws2_32.dll", "old": [], "new": ["connect"]})
    assert line == "Library ws2_32.dll: now also calls connect."
    hints = explain.pe_meaning([{"field": "has_signature", "old": True, "new": False}])
    assert "lost its signature" in hints[0]


def test_metadata_hints() -> None:
    assert explain.extension_mismatch(".jpg", "application/pdf")
    assert explain.extension_mismatch(".pdf", "application/pdf") is None
    assert explain.extension_mismatch(".txt", "text/plain") is None  # unknown type: no guess
    line = explain.permission_line("-rw-r--r--")
    assert line == "rw-r--r--: owner may read/write; group may read; everyone else may read."


def test_every_status_has_a_meaning() -> None:
    for status in ("valid", "not_signed", "invalid_digest", "untrusted", "invalid",
                   "unsupported", "not_pe", "error"):  # fmt: skip
        assert explain.signature_meaning(status) != status
    for status in ("matched", "no_match", "not_scanned", "error"):
        assert explain.yara_meaning(status) != status
    for status in ("verified", "mismatch", "incomplete"):
        assert explain.evidence_meaning(status) != status
    for change in ChangeType:
        assert explain.CHANGE_MEANING[change]


def test_explanations_are_translated() -> None:
    i18n.set_language("tr")
    assert explain.human_size(512) == "512 bayt"
    item = ChangeItem("a.txt", ChangeType.ADDED, None, _record())
    assert explain.change_summary(item) == "Yeni dosya: referansta yoktu."
