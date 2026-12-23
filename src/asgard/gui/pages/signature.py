"""Digital Signature page (module D)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import QCheckBox, QLabel, QPlainTextEdit, QPushButton, QSplitter, QWidget

from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.explain import revocation_text, section, signature_meaning
from asgard.gui.i18n import N_, tr
from asgard.gui.models import ROW_ROLE, Column, RowTableModel
from asgard.gui.pages.base import Page, make_table
from asgard.gui.theme.tokens import status_style
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker
from asgard.services.signature_service import (
    SignatureItem,
    SignatureOutcome,
    SignatureService,
    signatures_available,
)
from asgard.storage.database import Database

LIMITS_NOTE = N_(
    "Embedded Authenticode signatures are verified by Asgard itself, the same way on Windows "
    "and every Linux, against Microsoft's root list (mscerts). Catalog-signed Windows system "
    "files show as 'not signed'. Only the first "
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
            "explanation": short_signature(i.result.status.value),
            "version": None if i.pe is None else i.pe.version_info.get("FileVersion"),
            "item": i,
        }
        for i in items
    ]


SIGNATURE_SUMMARY = {
    "valid": N_("Signed and unchanged; publisher confirmed."),
    "not_signed": N_("No signature; publisher unknown."),
    "invalid_digest": N_("Changed after signing!"),
    "untrusted": N_("Signed, but the certificate is not trusted."),
    "revoked": N_("Signed with a withdrawn certificate!"),
    "invalid": N_("Signature damaged; cannot be checked."),
    "unsupported": N_("Signature type not supported; result unknown."),
    "not_pe": N_("Not a program file."),
    "error": N_("Could not be read."),
}


def short_signature(status: str) -> str:
    """Short explanation for the table."""
    return tr(SIGNATURE_SUMMARY[status]) if status in SIGNATURE_SUMMARY else status


def describe_signature(item: SignatureItem) -> str:
    """Detail text for one file."""
    r = item.result
    dash = "–"
    lines = [
        tr("File: {value}", value=item.rel_path),
        tr("Status: {value}", value=status_style(r.status.value).label),
        "",
        *section(tr("What it means"), [signature_meaning(r.status.value)]),
        *section(
            tr("Who signed it"),
            [
                tr("Signer: {value}", value=r.signer_subject or dash),
                tr("Issuer: {value}", value=r.issuer or dash),
                tr(
                    "The signer is the publisher named in the certificate; the issuer is the "
                    "certificate authority that vouched for it."
                ),
            ],
        ),
        *section(tr("Withdrawn certificates (revocation)"), [revocation_text(r.revocation.value)]),
        "■ " + tr("Technical details"),
        tr("Signer: {value}", value=r.signer_subject or dash),
        tr("Issuer: {value}", value=r.issuer or dash),
        tr("Serial: {value}", value=r.serial or dash),
        tr("Valid from: {value}", value=r.not_before or dash),
        tr("Valid to: {value}", value=r.not_after or dash),
        tr("Timestamp (countersignature): {value}", value=r.countersigned_at or dash),
        tr("Method: {value}", value=r.method),
    ]
    if r.detail:
        lines.append(tr("Detail: {value}", value=r.detail))
    if item.pe is not None:
        pe = item.pe
        lines += ["", f"PE: {pe.machine}, {pe.subsystem}, {'DLL' if pe.is_dll else 'EXE'}"]
        lines += [f"  {k}: {v}" for k, v in sorted(pe.version_info.items())]
    return "\n".join(lines)


def revocation_box() -> QCheckBox:
    """The online check is always the user's choice: it contacts outside servers."""
    box = QCheckBox(tr("Also ask online whether the certificates were withdrawn (revoked)"))
    box.setToolTip(
        tr(
            "Needs an internet connection. Asgard asks the certificate authority named in the "
            "certificate, so the authority sees which certificate is being checked. Files are "
            "never sent."
        )
    )
    return box


class SignaturePage(Page):
    """Check Authenticode signatures of EXE/DLL files."""

    title = "Digital Signature"
    clearable = True
    subtitle = "Authenticode signatures of EXE and DLL files: status, signer and validity."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        card = Card(tr("Check signatures"))
        self.path = PathPicker(tr("File or folder with EXE/DLL files"))
        card.body.addWidget(self.path)
        note = QLabel(tr(LIMITS_NOTE))
        note.setWordWrap(True)
        note.setObjectName("PageSubtitle")
        card.body.addWidget(note)
        self.revocation = revocation_box()
        card.body.addWidget(self.revocation)
        self.run_button = QPushButton(tr("Check signatures"))
        self.run_button.setObjectName("Primary")
        self.run_button.clicked.connect(self.start)
        card.body.addWidget(self.run_button, 0, Qt.AlignmentFlag.AlignRight)
        self.layout_.addWidget(card)
        self.available, self.unavailable_reason = signatures_available()
        if not self.available:
            self.run_button.setEnabled(False)
            self.banner.show_message(
                "warning",
                tr("Not available on this system. {reason}.", reason=self.unavailable_reason),
            )

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        self.model = RowTableModel(
            [
                Column("rel_path", tr("File"), "mono"),
                Column("status", tr("Status"), "status"),
                Column("signer", tr("Signer")),
                Column("issuer", tr("Issuer")),
                Column("not_after", tr("Valid to")),
                Column("version", tr("File version")),
                Column("explanation", tr("Explanation")),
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
        self.detail.setPlaceholderText(tr("Select a file to see certificate details."))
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
            self.banner.show_message("warning", tr("Choose a file or folder first."))
            return
        options = self.context.settings.scan_options()
        online = self.revocation.isChecked()

        def work(db: Database, cancel: CancellationToken, progress: Any) -> SignatureOutcome:
            return SignatureService(db, scan_options=options, check_revocation=online).analyze(
                target, cancel=cancel, progress=progress
            )

        self.banner.hide()
        self.progress.start(tr("Checking signatures"))
        job = self.context.run_job(tr("Checking signatures"), work)
        job.signals.progress.connect(self.progress.update_progress)
        job.signals.succeeded.connect(self.show_outcome)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))
        job.signals.finished.connect(self.progress.stop)

    def show_outcome(self, outcome: SignatureOutcome) -> None:
        """Show results and a summary line."""
        self.model.set_rows(signature_rows(outcome.items))
        statuses: dict[str, int] = outcome.run.summary.get("statuses", {})
        if not outcome.items:
            self.banner.show_message("info", tr("No EXE/DLL files were found."))
            return
        text = ", ".join(f"{n} {status_style(s).label}" for s, n in sorted(statuses.items()))
        bad = sum(
            statuses.get(s, 0)
            for s in ("invalid_digest", "revoked", "invalid", "untrusted", "unsupported", "error")
        )
        message = tr("{count} files: {details}.", count=len(outcome.items), details=text)
        unanswered = outcome.run.summary.get("revocation", {}).get("unknown", 0)
        if unanswered:
            message += " " + tr(
                "For {count} of them the certificate authority gave no usable answer about "
                "withdrawn certificates.",
                count=unanswered,
            )
        self.banner.show_message("warning" if bad or unanswered else "info", message)

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        self.detail.setPlainText(describe_signature(row["item"]) if row else "")
