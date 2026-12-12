"""Reporting: a format-independent report model and its PDF / JSON / CSV writers.

The package depends only on :mod:`asgard.core` and never reads the database;
:mod:`asgard.services.report_service` builds the model from stored runs.
"""

from asgard.reporting.csv_exporter import write_csv
from asgard.reporting.json_exporter import write_json
from asgard.reporting.pdf_exporter import write_pdf
from asgard.reporting.report_model import DISCLAIMER, Report, Table, platform_notes

__all__ = [
    "DISCLAIMER",
    "Report",
    "Table",
    "platform_notes",
    "write_csv",
    "write_json",
    "write_pdf",
]
