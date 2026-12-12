"""Module E: MIME detection and metadata reports."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from asgard.core.enums import EntryType, HashAlgorithm, ReadStatus
from asgard.modules.metadata import MetadataAnalyzer, detect_mime
from asgard.modules.metadata.analyzer import VERSION_INFO_NOTE
from asgard.modules.metadata.mime import sniff
from asgard.platform import get_platform_adapter

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
PE = b"MZ\x90\x00" + b"\x00" * 60


@pytest.mark.parametrize(
    ("head", "name", "expected", "source"),
    [
        (PNG, "picture.dat", "image/png", "content"),  # content wins over a wrong extension
        (b"%PDF-1.7\n", "doc.pdf", "application/pdf", "content"),
        (PE, "tool.exe", "application/vnd.microsoft.portable-executable", "content"),
        (b"plain words", "notes", "text/plain", "content"),
        (b"", "empty.bin", "application/x-empty", "content"),
        (b"\x00\x01\x02\x03", "blob", None, "unknown"),
    ],
)
def test_sniff(head: bytes, name: str, expected: str | None, source: str) -> None:
    result = sniff(head, name)
    assert result.mime_type == expected
    assert result.source == source


def test_extension_fallback() -> None:
    result = sniff(b"\x00\x01\x02\x03", "page.html")
    assert (result.mime_type, result.source) == ("text/html", "extension")


def test_detect_mime_hook() -> None:
    assert detect_mime(PNG, "x") == "image/png"


def test_report_for_file(tmp_path: Path) -> None:
    target = tmp_path / "image.PNG"
    target.write_bytes(PNG)
    records, reports = MetadataAnalyzer(get_platform_adapter()).analyze(target)
    report = reports[0]
    assert report.name == "image.PNG" and report.extension == ".png"
    assert report.entry_type is EntryType.FILE and report.read_status is ReadStatus.OK
    assert report.size == len(PNG)
    assert (report.mime_type, report.mime_source) == ("image/png", "content")
    assert set(report.hashes) == {HashAlgorithm.SHA256, HashAlgorithm.SHA512}
    assert report.timestamps["modified"] and report.timestamps["modified"].endswith("Z")
    assert report.version_info is None and report.notes["version_info"] == VERSION_INFO_NOTE
    assert records[0].mime_type == "image/png"
    data = report.as_dict()
    assert data["hashes"]["sha256"] == report.hashes[HashAlgorithm.SHA256]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX permissions")
def test_permissions_string(tmp_path: Path) -> None:
    target = tmp_path / "script.sh"
    target.write_text("#!/bin/sh\n")
    os.chmod(target, 0o750)
    report = MetadataAnalyzer(get_platform_adapter()).analyze(target)[1][0]
    assert report.permissions == "-rwxr-x---"
    assert report.owner


def test_report_for_tree(sample_tree: Path) -> None:
    _records, reports = MetadataAnalyzer(get_platform_adapter()).analyze(sample_tree)
    by_path = {r.rel_path: r for r in reports}
    assert by_path["sub"].entry_type is EntryType.DIRECTORY
    assert by_path["sub"].mime_type is None and by_path["sub"].mime_source == "not_applicable"
    assert by_path["a.txt"].mime_type == "text/plain"
    assert by_path["empty.txt"].mime_type in ("application/x-empty", "text/plain")
