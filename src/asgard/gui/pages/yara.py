"""YARA Scanner page (optional module F)."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import QLabel, QPlainTextEdit, QPushButton, QSplitter, QWidget

from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.models import ROW_ROLE, Column, RowTableModel
from asgard.gui.pages.base import Page, make_table
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker
from asgard.services.yara_service import YaraItem, YaraOutcome, YaraService, yara_available
from asgard.storage.database import Database

LIMITS_NOTE = (
    "Rules come from one .yar/.yara file or a folder of them; each file is its own namespace "
    "and 'include' is disabled, so the recorded rule-set SHA-256 covers every rule that ran. "
    "Files are read read-only and passed to YARA as bytes. Files over 256 MiB are not scanned "
    "and each file has a 60 s rule timeout. A match means a rule matched, not that the file "
    "is malicious."
)


def yara_status(item: YaraItem) -> str:
    """Status key for one file."""
    r = item.result
    if r.error:
        return "error"
    if r.skipped:
        return "not_scanned"
    return "matched" if r.matches else "no_match"


def yara_rows(items: list[YaraItem]) -> list[dict[str, Any]]:
    """Table rows, files with matches or problems first."""
    order = {"matched": 0, "error": 1, "not_scanned": 2, "no_match": 3}
    rows = [
        {
            "rel_path": i.rel_path,
            "status": yara_status(i),
            "rules": ", ".join(m.rule for m in i.result.matches) or None,
            "tags": ", ".join(sorted({t for m in i.result.matches for t in m.tags})) or None,
            "item": i,
        }
        for i in items
    ]
    return sorted(rows, key=lambda r: (order[r["status"]], r["rel_path"]))


def describe_yara(item: YaraItem) -> str:
    """Detail text for one file."""
    r = item.result
    lines = [f"File: {item.rel_path}", f"Status: {yara_status(item).replace('_', ' ')}"]
    if r.error or r.skipped:
        lines.append(f"Reason: {r.error or r.skipped}")
    for m in r.matches:
        lines += ["", f"Rule: {m.rule}", f"  Rule file: {m.namespace}"]
        if m.tags:
            lines.append(f"  Tags: {' '.join(m.tags)}")
        lines += [f"  {k}: {json.dumps(v, ensure_ascii=False)}" for k, v in sorted(m.meta.items())]
        lines += [
            f"  {s['identifier']} at offset {s['offset']} ({s['length']} bytes)" for s in m.strings
        ]
    return "\n".join(lines)


class YaraPage(Page):
    """Scan files with YARA rules (only when yara-python is installed)."""

    title = "YARA Scanner"
    subtitle = "Rule-based scanning of files with your own YARA rules (optional module)."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        card = Card("Scan with YARA rules")
        self.path = PathPicker("File or folder to scan")
        self.rules = PathPicker("Rule file (.yar/.yara) or folder of rules", read_only_hint=False)
        card.body.addWidget(self.path)
        card.body.addWidget(self.rules)
        note = QLabel(LIMITS_NOTE)
        note.setWordWrap(True)
        note.setObjectName("PageSubtitle")
        card.body.addWidget(note)
        self.run_button = QPushButton("Scan")
        self.run_button.setObjectName("Primary")
        self.run_button.clicked.connect(self.start)
        card.body.addWidget(self.run_button, 0, Qt.AlignmentFlag.AlignRight)
        self.layout_.addWidget(card)
        self.available, self.unavailable_reason = yara_available()
        if not self.available:
            self.run_button.setEnabled(False)
            self.banner.show_message(
                "warning",
                f"YARA is not installed; the rest of Asgard works normally. "
                f"{self.unavailable_reason}.",
            )

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        self.model = RowTableModel(
            [
                Column("rel_path", "File", "mono"),
                Column("status", "Status", "status"),
                Column("rules", "Matched rules"),
                Column("tags", "Tags"),
            ]
        )
        self.table = make_table()
        self.table.setModel(self.model)
        self.table.setColumnWidth(0, 280)
        self.table.setColumnWidth(1, 140)
        self.table.setColumnWidth(2, 260)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Mono")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText("Select a file to see matched rules and strings.")
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        self.layout_.addWidget(splitter, 1)

        self.context.job_started.connect(lambda _t: self.run_button.setEnabled(False))
        self.context.job_finished.connect(lambda: self.run_button.setEnabled(self.available))

    def start(self) -> None:
        """Start the scan."""
        target, rules = self.path.path, self.rules.path
        if not target or not rules:
            self.banner.show_message("warning", "Choose what to scan and a rule file or folder.")
            return
        options = self.context.settings.scan_options()

        def work(db: Database, cancel: CancellationToken, progress: Any) -> YaraOutcome:
            return YaraService(db, scan_options=options).scan(
                target, rules, cancel=cancel, progress=progress
            )

        self.banner.hide()
        self.progress.start("Scanning with YARA")
        job = self.context.run_job("Scanning with YARA", work)
        job.signals.progress.connect(self.progress.update_progress)
        job.signals.succeeded.connect(self.show_outcome)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))
        job.signals.finished.connect(self.progress.stop)

    def show_outcome(self, outcome: YaraOutcome) -> None:
        """Show results and a summary line."""
        self.model.set_rows(yara_rows(outcome.items))
        s = outcome.run.summary
        text = (
            f"{s.get('scanned', 0)} files scanned with {outcome.rules.rule_count} rules: "
            f"{s.get('matched_files', 0)} with matches ({s.get('matches', 0)} matches)"
        )
        problems = s.get("errors", 0) + s.get("skipped", 0)
        if problems:
            text += f", {problems} not scanned"
        level = "warning" if s.get("matched_files") or s.get("errors") else "info"
        self.banner.show_message(level, f"{text}. Rule set {outcome.rules.sha256[:16]}….")

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        self.detail.setPlainText(describe_yara(row["item"]) if row else "")
