"""CSV export: the findings table only, one row per finding.

The file starts with a UTF-8 byte order mark so spreadsheet programs read
non-ASCII paths correctly. Each row carries the run id. Cells that a
spreadsheet would run as a formula (leading ``=``, ``+``, ``-``, ``@``, tab
or carriage return) are prefixed with an apostrophe. Run details, audit
timeline and chain head are in the JSON and PDF exports.
"""

from __future__ import annotations

import csv
import json
import os
from typing import Any

from asgard.reporting.report_model import Report

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, dict)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    text = str(value)
    if text.startswith(_FORMULA_START) and not _is_number(text):
        return "'" + text
    return text


def _is_number(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return True


def write_csv(report: Report, path: str | os.PathLike[str]) -> None:
    """Write the findings table of ``report`` as CSV."""
    table = report.findings
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["run_id", *(label for _, label in table.columns)])
        for row in table.rows:
            writer.writerow([report.run_id, *(_cell(row.get(k)) for k, _ in table.columns)])
