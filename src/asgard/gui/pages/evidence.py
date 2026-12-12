"""Evidence Analysis page (module C): before/after hashes, verified copies, re-verification."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from asgard.core.enums import AccessMode, HashAlgorithm, RunType
from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.explain import error_text, evidence_meaning, human_size, ns_to_text, section
from asgard.gui.i18n import N_, tr
from asgard.gui.models import ROW_ROLE, Column, RowTableModel
from asgard.gui.pages.base import Page, make_table
from asgard.gui.theme.tokens import status_style
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker
from asgard.modules.evidence import HashObservation
from asgard.services.evidence_service import (
    EvidenceItemOutcome,
    EvidenceOutcome,
    EvidenceService,
)
from asgard.storage.audit import AuditLog
from asgard.storage.database import Database
from asgard.storage.repositories import RunRepository, RunRow

READ_ONLY_NOTE = N_(
    "Asgard opens evidence read-only and never writes to it, but the operating system may "
    "still update access times while reading. For real evidence use a hardware write "
    "blocker, a read-only mount or an image copy."
)


def item_rows(items: list[EvidenceItemOutcome]) -> list[dict[str, Any]]:
    """Table rows for evidence items."""
    return [
        {
            "source": i.source_path,
            "status": i.status.value,
            "pre": i.pre.hashes.get(HashAlgorithm.SHA256)
            or i.pre.hashes.get(HashAlgorithm.SHA512),
            "post": None
            if i.post is None
            else i.post.hashes.get(HashAlgorithm.SHA256)
            or i.post.hashes.get(HashAlgorithm.SHA512),
            "reason": evidence_summary(i.status.value),
            "item": i,
        }
        for i in items
    ]


EVIDENCE_SUMMARY = {
    "verified": N_("Before and after hashes match: unchanged."),
    "mismatch": N_("Hashes differ: the file or the copy is not identical."),
    "incomplete": N_("A reading failed: integrity not confirmed."),
}


def evidence_summary(status: str) -> str:
    """Short verdict for the table."""
    return tr(EVIDENCE_SUMMARY[status]) if status in EVIDENCE_SUMMARY else status


def _observation_lines(title: str, obs: HashObservation | None) -> list[str]:
    if obs is None:
        return [tr("{side}: not taken", side=title), ""]
    lines = [f"{title}: {obs.path}", "  " + tr("at: {time}", time=obs.at or "–")]
    if obs.error_code:
        lines.append("  " + tr("could not be read: {cause}",
                               cause=error_text(obs.error_code, obs.error_message)))  # fmt: skip
    lines += [f"  {a.value}: {h}" for a, h in sorted(obs.hashes.items())]
    if obs.metadata is not None:
        m = obs.metadata
        lines.append("  " + tr("size: {size}", size=human_size(m.size)))
        lines.append("  " + tr("modified: {time}", time=ns_to_text(m.mtime_ns)))
        lines.append("  " + tr("accessed: {time}", time=ns_to_text(m.atime_ns)))
    return [*lines, ""]


def _hash_checks(item: EvidenceItemOutcome) -> list[str]:
    """``SHA-256: before = after ✓`` lines for every reading pair."""
    checks: list[str] = []
    pairs = [(tr("after"), item.post)]
    if item.copy is not None:
        pairs.insert(0, (tr("working copy"), item.copy))
    for algo, before in sorted(item.pre.hashes.items()):
        for label, other in pairs:
            if other is None or algo not in other.hashes:
                continue
            same = other.hashes[algo] == before
            mark = "✓" if same else "✕"
            verdict = tr("identical") if same else tr("DIFFERENT")
            checks.append(f"{mark} {algo.value.upper().replace('SHA', 'SHA-')}: " + tr(
                "before = {other}: {verdict}", other=label, verdict=verdict))  # fmt: skip
    pre_meta, post_meta = item.pre.metadata, item.post.metadata if item.post else None
    if pre_meta is not None and post_meta is not None:
        if pre_meta.atime_ns != post_meta.atime_ns:
            checks.append(tr(
                "Note: the access time changed while reading. This is done by the operating "
                "system and does not change the content."
            ))  # fmt: skip
        if pre_meta.mtime_ns != post_meta.mtime_ns:
            checks.append(tr(
                "Warning: the modified time changed between the readings: something wrote "
                "to the file while it was being handled."
            ))  # fmt: skip
    return checks


def describe_item(item: EvidenceItemOutcome) -> str:
    """Detail text: verdict, hash checks, meaning, then every reading."""
    lines = [
        tr("Source: {path}", path=item.source_path),
        tr("Result: {result}", result=status_style(item.status.value).label),
        "",
    ]
    lines += section(tr("Summary"), [evidence_summary(item.status.value)])
    lines += section(tr("Hash checks"), _hash_checks(item))
    lines += section(tr("What it means"), [evidence_meaning(item.status.value)])
    readings = _observation_lines(tr("Before"), item.pre)
    if item.copy is not None:
        readings += _observation_lines(tr("Working copy"), item.copy)
    readings += _observation_lines(tr("After"), item.post)
    readings.append(tr("Service note: {reason}", reason=item.reason))
    lines += section(tr("Technical details"), readings)
    return "\n".join(lines).rstrip()


def run_label(run: RunRow) -> str:
    """Combo box text for an evidence run."""
    case = run.parameters.get("case_label") or tr("no case label")
    items = (run.summary or {}).get("items", "?")
    kind = tr("re-verification") if run.parameters.get("reverifies_run_id") else tr("acquisition")
    when = run.started_at[:19].replace("T", " ")
    return f"{when} · {case} · " + tr("{count} items", count=items) + f" · {kind}"


class EvidencePage(Page):
    """Acquire evidence with before/after hashes and re-verify it later."""

    title = "Evidence Analysis"
    clearable = True
    subtitle = "Hash evidence before and after handling; any change is reported, never hidden."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        top = QHBoxLayout()
        top.addWidget(self._acquire_card(), 3)
        top.addWidget(self._reverify_card(), 2)
        self.layout_.addLayout(top)

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        self.model = RowTableModel(
            [
                Column("source", tr("Source"), "mono"),
                Column("status", tr("Result"), "status"),
                Column("pre", tr("Hash before"), "mono"),
                Column("post", tr("Hash after"), "mono"),
                Column("reason", tr("Explanation")),
            ]
        )
        self.table = make_table()
        self.table.setModel(self.model)
        self.table.setColumnWidth(0, 320)
        self.table.setColumnWidth(2, 220)
        self.table.setColumnWidth(3, 220)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Mono")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText(tr("Select an item to see its hashes and timestamps."))
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        self.layout_.addWidget(splitter, 1)

        self.context.job_started.connect(lambda _t: self._set_enabled(False))
        self.context.job_finished.connect(lambda: self._set_enabled(True))

    # ------------------------------------------------------------------ layout

    def _acquire_card(self) -> Card:
        card = Card(tr("Acquire evidence"))
        form = QFormLayout()
        self.case_label = QLineEdit()
        self.case_label.setPlaceholderText(tr("e.g. CASE-2026-014 (optional)"))
        form.addRow(tr("Case label"), self.case_label)
        card.body.addLayout(form)

        self.sources = QListWidget()
        self.sources.setMaximumHeight(110)
        card.body.addWidget(self.sources)
        buttons = QHBoxLayout()
        add_files = QPushButton(tr("Add files…"))
        add_files.clicked.connect(self._add_files)
        add_folder = QPushButton(tr("Add folder…"))
        add_folder.clicked.connect(self._add_folder)
        remove = QPushButton(tr("Remove"))
        remove.clicked.connect(self._remove_selected)
        clear = QPushButton(tr("Clear"))
        clear.clicked.connect(self.sources.clear)
        for b in (add_files, add_folder, remove, clear):
            buttons.addWidget(b)
        buttons.addStretch(1)
        card.body.addLayout(buttons)

        self.in_place = QRadioButton(tr("Analyse in place (read-only)"))
        self.in_place.setChecked(True)
        self.with_copy = QRadioButton(tr("Make a verified working copy in:"))
        group = QButtonGroup(self)
        group.addButton(self.in_place)
        group.addButton(self.with_copy)
        self.copy_dir = PathPicker(
            tr("Folder for working copies (outside the evidence)"),
            allow_file=False,
            read_only_hint=False,
        )
        self.copy_dir.setEnabled(False)
        self.with_copy.toggled.connect(self.copy_dir.setEnabled)
        card.body.addWidget(self.in_place)
        card.body.addWidget(self.with_copy)
        card.body.addWidget(self.copy_dir)

        note = QLabel(tr(READ_ONLY_NOTE))
        note.setWordWrap(True)
        note.setObjectName("PageSubtitle")
        card.body.addWidget(note)
        self.acquire_button = QPushButton(tr("Hash and verify"))
        self.acquire_button.setObjectName("Primary")
        self.acquire_button.clicked.connect(self.start_acquire)
        card.body.addWidget(self.acquire_button, 0, Qt.AlignmentFlag.AlignRight)
        return card

    def _reverify_card(self) -> Card:
        card = Card(tr("Re-verify earlier evidence"))
        text = QLabel(
            tr(
                "Hash the sources of an earlier evidence run again and compare them with the "
                "hashes recorded then. The earlier run is integrity-checked first."
            )
        )
        text.setWordWrap(True)
        text.setObjectName("PageSubtitle")
        card.body.addWidget(text)
        self.runs = QComboBox()
        card.body.addWidget(self.runs)
        self.reverify_button = QPushButton(tr("Re-verify"))
        self.reverify_button.clicked.connect(self.start_reverify)
        card.body.addWidget(self.reverify_button, 0, Qt.AlignmentFlag.AlignRight)
        holder = QVBoxLayout()
        holder.addStretch(1)
        card.body.addLayout(holder)
        return card

    # ----------------------------------------------------------------- sources

    def add_sources(self, paths: list[str]) -> None:
        """Add paths to the source list, skipping duplicates."""
        existing = {self.sources.item(i).text() for i in range(self.sources.count())}
        for path in paths:
            if path and path not in existing:
                self.sources.addItem(path)
                existing.add(path)

    def source_paths(self) -> list[str]:
        """Paths currently in the source list."""
        return [self.sources.item(i).text() for i in range(self.sources.count())]

    def _add_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, tr("Select evidence files"))
        self.add_sources(files)

    def _add_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, tr("Select evidence folder"))
        self.add_sources([folder] if folder else [])

    def _remove_selected(self) -> None:
        for item in self.sources.selectedItems():
            self.sources.takeItem(self.sources.row(item))

    # -------------------------------------------------------------------- jobs

    def refresh(self) -> None:
        """Reload the list of evidence runs for re-verification."""
        with self.context.open_database() as db:
            runs = RunRepository(db, AuditLog(db)).list_recent(200, RunType.EVIDENCE)
        current = self.runs.currentData()
        self.runs.clear()
        for run in runs:
            if run.sealed:
                self.runs.addItem(run_label(run), run.id)
        index = self.runs.findData(current)
        self.runs.setCurrentIndex(max(index, 0))
        self.reverify_button.setEnabled(self.runs.count() > 0 and not self.context.busy)

    def start_acquire(self) -> None:
        """Validate the form and start an acquisition job."""
        sources = self.source_paths()
        if not sources:
            self.banner.show_message("warning", tr("Add at least one evidence file or folder."))
            return
        mode = AccessMode.VERIFIED_COPY if self.with_copy.isChecked() else AccessMode.IN_PLACE
        copy_dir = self.copy_dir.path or None
        if mode is AccessMode.VERIFIED_COPY and not copy_dir:
            self.banner.show_message("warning", tr("Choose a folder for the working copies."))
            return
        label = self.case_label.text().strip() or None
        algorithms = self.context.settings.scan_options().algorithms

        def work(db: Database, cancel: CancellationToken, progress: Any) -> EvidenceOutcome:
            return EvidenceService(db, algorithms=algorithms).acquire(
                sources, case_label=label, mode=mode, copy_dir=copy_dir,
                cancel=cancel, progress=progress,
            )  # fmt: skip

        self._run(tr("Hashing evidence"), work)

    def start_reverify(self) -> None:
        """Start re-verification of the selected evidence run."""
        run_id = self.runs.currentData()
        if not run_id:
            self.banner.show_message("warning", tr("There is no evidence run to re-verify yet."))
            return

        def work(db: Database, cancel: CancellationToken, progress: Any) -> EvidenceOutcome:
            return EvidenceService(db).reverify(run_id, cancel=cancel, progress=progress)

        self._run(tr("Re-verifying evidence"), work)

    def _run(self, title: str, work: Any) -> None:
        self.banner.hide()
        self.progress.start(title)
        job = self.context.run_job(title, work)
        job.signals.progress.connect(self.progress.update_progress)
        job.signals.succeeded.connect(self.show_outcome)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))
        job.signals.finished.connect(self.progress.stop)

    def show_outcome(self, outcome: EvidenceOutcome) -> None:
        """Show the items of a finished run and a one-line verdict."""
        self.model.set_rows(item_rows(outcome.items))
        s = outcome.run.summary
        counts = tr(
            "{verified} verified, {mismatch} mismatch, {incomplete} incomplete",
            verified=s.get("verified", 0),
            mismatch=s.get("mismatch", 0),
            incomplete=s.get("incomplete", 0),
        )
        if outcome.skipped:
            counts += ", " + tr(
                "{count} skipped (links or unreadable paths)", count=len(outcome.skipped)
            )
        if s.get("cancelled"):
            self.banner.show_message(
                "warning", tr("Cancelled; partial run recorded. {counts}.", counts=counts)
            )
        elif s.get("mismatch"):
            self.banner.show_message("error", tr("Hash mismatch found: {counts}.", counts=counts))
        elif s.get("incomplete") or outcome.skipped:
            self.banner.show_message(
                "warning", tr("Not every item could be verified: {counts}.", counts=counts)
            )
        else:
            self.banner.show_message("success", tr("All items verified: {counts}.", counts=counts))
        self.refresh()

    def _set_enabled(self, enabled: bool) -> None:
        self.acquire_button.setEnabled(enabled)
        self.reverify_button.setEnabled(enabled and self.runs.count() > 0)

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        self.detail.setPlainText(describe_item(row["item"]) if row else "")
