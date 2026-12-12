"""Digital Signature page (module D)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import QLabel, QPlainTextEdit, QPushButton, QSplitter, QWidget

from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.models import ROW_ROLE, Column, RowTableModel
from asgard.gui.pages.base import Page, make_table
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker
from asgard.services.signature_service import (
    SignatureItem,
    SignatureOutcome,
    SignatureService,
    signatures_available,
)
from asgard.storage.database import Database

LIMITS_NOTE = (
    "Embedded Authenticode signatures are verified by Asgard itself, the same way on Windows "
    "and every Linux, against Microsoft's root list (mscerts). Catalog-signed Windows system "
    "files show as 'not signed'. Revocation (CRL/OCSP) is not checked, and only the first "
    "signature is verified (nested ones are counted). Unimplemented formats show as "
    "'unsupported', never as valid. 'Not signed' is an observation, not a verdict."
)


def signature_rows(items: list[SignatureItem]) -> list[dict[str, Any]]:
    """Table rows for signature results."""
    return [
        {
            "rel_path": i.rel_path,
            "status": i.result.status.value,
            "signer": i.result.signer_subject,
            "issuer": i.result.issuer,
            "not_after": i.result.not_after,
            "version": None if i.pe is None else i.pe.version_info.get("FileVersion"),
            "item": i,
        }
        for i in items
    ]


def describe_signature(item: SignatureItem) -> str:
    """Detail text for one file."""
    r = item.result
    lines = [
        f"File: {item.rel_path}",
        f"Status: {r.status.value}",
        f"Signer: {r.signer_subject or '–'}",
        f"Issuer: {r.issuer or '–'}",
        f"Serial: {r.serial or '–'}",
        f"Valid from: {r.not_before or '–'}",
        f"Valid to: {r.not_after or '–'}",
        f"Timestamp (countersignature): {r.countersigned_at or '–'}",
        f"Method: {r.method}",
    ]
    if r.detail:
        lines += ["", f"Detail: {r.detail}"]
    if item.pe is not None:
        pe = item.pe
        lines += ["", f"PE: {pe.machine}, {pe.subsystem}, {'DLL' if pe.is_dll else 'EXE'}"]
        lines += [f"  {k}: {v}" for k, v in sorted(pe.version_info.items())]
    return "\n".join(lines)


class SignaturePage(Page):
    """Check Authenticode signatures of EXE/DLL files."""

    title = "Digital Signature"
    subtitle = "Authenticode signatures of EXE and DLL files: status, signer and validity."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        card = Card("Check signatures")
        self.path = PathPicker("File or folder with EXE/DLL files")
        card.body.addWidget(self.path)
        note = QLabel(LIMITS_NOTE)
        note.setWordWrap(True)
        note.setObjectName("PageSubtitle")
        card.body.addWidget(note)
        self.run_button = QPushButton("Check signatures")
        self.run_button.setObjectName("Primary")
        self.run_button.clicked.connect(self.start)
        card.body.addWidget(self.run_button, 0, Qt.AlignmentFlag.AlignRight)
        self.layout_.addWidget(card)
        self.available, self.unavailable_reason = signatures_available()
        if not self.available:
            self.run_button.setEnabled(False)
            self.banner.show_message(
                "warning", f"Not available on this system. {self.unavailable_reason}."
            )

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        self.model = RowTableModel(
            [
                Column("rel_path", "File", "mono"),
                Column("status", "Status", "status"),
                Column("signer", "Signer"),
                Column("issuer", "Issuer"),
                Column("not_after", "Valid to"),
                Column("version", "File version"),
            ]
        )
        self.table = make_table()
        self.table.setModel(self.model)
        self.table.setColumnWidth(0, 300)
        self.table.setColumnWidth(1, 140)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Mono")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText("Select a file to see certificate details.")
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        self.layout_.addWidget(splitter, 1)

        self.context.job_started.connect(lambda _t: self.run_button.setEnabled(False))
        self.context.job_finished.connect(lambda: self.run_button.setEnabled(self.available))

    def start(self) -> None:
        """Start the signature check."""
        target = self.path.path
        if not target:
            self.banner.show_message("warning", "Choose a file or folder first.")
            return
        options = self.context.settings.scan_options()

        def work(db: Database, cancel: CancellationToken, progress: Any) -> SignatureOutcome:
            return SignatureService(db, scan_options=options).analyze(
                target, cancel=cancel, progress=progress
            )

        self.banner.hide()
        self.progress.start("Checking signatures")
        job = self.context.run_job("Checking signatures", work)
        job.signals.progress.connect(self.progress.update_progress)
        job.signals.succeeded.connect(self.show_outcome)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))
        job.signals.finished.connect(self.progress.stop)

    def show_outcome(self, outcome: SignatureOutcome) -> None:
        """Show results and a summary line."""
        self.model.set_rows(signature_rows(outcome.items))
        statuses: dict[str, int] = outcome.run.summary.get("statuses", {})
        if not outcome.items:
            self.banner.show_message("info", "No EXE/DLL files were found.")
            return
        text = ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in sorted(statuses.items()))
        bad = sum(
            statuses.get(s, 0)
            for s in ("invalid_digest", "invalid", "untrusted", "unsupported", "error")
        )
        self.banner.show_message(
            "warning" if bad else "info", f"{len(outcome.items)} files: {text}."
        )

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        self.detail.setPlainText(describe_signature(row["item"]) if row else "")
