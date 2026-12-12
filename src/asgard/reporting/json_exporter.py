"""JSON export: the complete report model, UTF-8, stable key order."""

from __future__ import annotations

import json
import os

from asgard.reporting.report_model import Report


def write_json(report: Report, path: str | os.PathLike[str]) -> None:
    """Write ``report`` as indented UTF-8 JSON."""
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report.as_dict(), fh, ensure_ascii=False, indent=2)
        fh.write("\n")
