"""Exporters without the database: CSV safety and JSON round trip."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from asgard.reporting import Report, Table, platform_notes, write_csv, write_json


def _report(rows: list[dict[str, object]]) -> Report:
    return Report(
        title="T", generated_at="2026-01-01T00:00:00Z", generated_by="u", app_version="0",
        run={"run_id": "run-1"}, environment={"os_name": "Linux"}, parameters={}, summary={},
        findings=Table("Files", [("path", "Path"), ("size", "Size"), ("extra", "Extra")], rows),
        timeline=Table("Audit timeline", [("seq", "Seq")], [{"seq": 1}]),
        chain_head={"seq": 1, "entry_hash": "a" * 64},
    )  # fmt: skip


def test_csv_neutralises_formulas_but_keeps_numbers(tmp_path: Path) -> None:
    rows: list[dict[str, object]] = [
        {"path": '=HYPERLINK("x")', "size": -5, "extra": None},
        {"path": "+cmd", "size": 3, "extra": {"k": "ğ"}},
        {"path": "@sum", "size": None, "extra": True},
        {"path": "çalışma.txt", "size": 0, "extra": [1, 2]},
    ]
    out = tmp_path / "r.csv"
    write_csv(_report(rows), out)
    assert out.read_bytes().startswith(b"\xef\xbb\xbf")
    with open(out, encoding="utf-8-sig", newline="") as fh:
        table = list(csv.reader(fh))
    assert table[0] == ["run_id", "Path", "Size", "Extra"]
    assert table[1] == ["run-1", '\'=HYPERLINK("x")', "-5", ""]
    assert table[2][1] == "'+cmd" and table[2][3] == '{"k": "ğ"}'
    assert table[3][1:] == ["'@sum", "", "true"]
    assert table[4][1:] == ["çalışma.txt", "0", "[1, 2]"]


def test_json_contains_every_section(tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    write_json(_report([{"path": "ğ.txt", "size": 1}]), out)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert set(data) == {"report", "run", "environment", "parameters", "summary", "findings",
                         "extra_tables", "timeline", "chain_head", "notes"}  # fmt: skip
    assert data["findings"]["rows"] == [{"path": "ğ.txt", "size": 1, "extra": None}]
    assert "ğ.txt" in out.read_text(encoding="utf-8")  # not \\u-escaped


def test_platform_notes_depend_on_os() -> None:
    assert any(n.startswith("Linux:") for n in platform_notes("Linux"))
    assert any(n.startswith("Windows:") for n in platform_notes("Windows"))
    assert not any(n.startswith(("Linux:", "Windows:")) for n in platform_notes("Darwin"))
