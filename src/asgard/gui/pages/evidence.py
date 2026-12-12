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
from asgard.gui.models import ROW_ROLE, Column, RowTableModel
from asgard.gui.pages.base import Page, make_table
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

READ_ONLY_NOTE = (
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
            "reason": i.reason,
            "item": i,
        }
        for i in items
    ]


def _observation_lines(title: str, obs: HashObservation | None) -> list[str]:
    if obs is None:
        return [f"{title}: not taken"]
    lines = [f"{title}: {obs.path}", f"  at: {obs.at or '–'}"]
    if obs.error_code:
        lines.append(f"  error: {obs.error_code} {obs.error_message or ''}".rstrip())
    lines += [f"  {a.value}: {h}" for a, h in sorted(obs.hashes.items())]
    if obs.metadata is not None:
        m = obs.metadata
        lines.append(f"  size: {m.size} bytes, mtime_ns: {m.mtime_ns}, atime_ns: {m.atime_ns}")
    return lines


def describe_item(item: EvidenceItemOutcome) -> str:
    """Detail text for one evidence item."""
    lines = [f"Source: {item.source_path}", f"Result: {item.status.value} ({item.reason})", ""]
    lines += _observation_lines("Before", item.pre)
    if item.copy is not None:
        lines += ["", *_observation_lines("Working copy", item.copy)]
    lines += ["", *_observation_lines("After", item.post)]
    return "\n".join(lines)


def run_label(run: RunRow) -> str:
    """Combo box text for an evidence run."""
    case = run.parameters.get("case_label") or "no case label"
    items = (run.summary or {}).get("items", "?")
    kind = "re-verification" if run.parameters.get("reverifies_run_id") else "acquisition"
    return f"{run.started_at[:19].replace('T', ' ')} · {case} · {items} items · {kind}"


class EvidencePage(Page):
    """Acquire evidence with before/after hashes and re-verify it later."""

    title = "Evidence Analysis"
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
                Column("source", "Source", "mono"),
                Column("status", "Result", "status"),
                Column("pre", "Hash before", "mono"),
                Column("post", "Hash after", "mono"),
                Column("reason", "Reason"),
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
        self.detail.setPlaceholderText("Select an item to see its hashes and timestamps.")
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
        card = Card("Acquire evidence")
        form = QFormLayout()
        self.case_label = QLineEdit()
        self.case_label.setPlaceholderText("e.g. CASE-2026-014 (optional)")
        form.addRow("Case label", self.case_label)
        card.body.addLayout(form)

        self.sources = QListWidget()
        self.sources.setMaximumHeight(110)
        card.body.addWidget(self.sources)
        buttons = QHBoxLayout()
        add_files = QPushButton("Add files…")
        add_files.clicked.connect(self._add_files)
        add_folder = QPushButton("Add folder…")
        add_folder.clicked.connect(self._add_folder)
        remove = QPushButton("Remove")
        remove.clicked.connect(self._remove_selected)
        clear = QPushButton("Clear")
        clear.clicked.connect(self.sources.clear)
        for b in (add_files, add_folder, remove, clear):
            buttons.addWidget(b)
        buttons.addStretch(1)
        card.body.addLayout(buttons)

        self.in_place = QRadioButton("Analyse in place (read-only)")
        self.in_place.setChecked(True)
        self.with_copy = QRadioButton("Make a verified working copy in:")
        group = QButtonGroup(self)
        group.addButton(self.in_place)
        group.addButton(self.with_copy)
        self.copy_dir = PathPicker(
            "Folder for working copies (outside the evidence)",
            allow_file=False,
            read_only_hint=False,
        )
        self.copy_dir.setEnabled(False)
        self.with_copy.toggled.connect(self.copy_dir.setEnabled)
        card.body.addWidget(self.in_place)
        card.body.addWidget(self.with_copy)
        card.body.addWidget(self.copy_dir)

        note = QLabel(READ_ONLY_NOTE)
        note.setWordWrap(True)
        note.setObjectName("PageSubtitle")
        card.body.addWidget(note)
        self.acquire_button = QPushButton("Hash and verify")
        self.acquire_button.setObjectName("Primary")
        self.acquire_button.clicked.connect(self.start_acquire)
        card.body.addWidget(self.acquire_button, 0, Qt.AlignmentFlag.AlignRight)
        return card

    def _reverify_card(self) -> Card:
        card = Card("Re-verify earlier evidence")
        text = QLabel(
            "Hash the sources of an earlier evidence run again and compare them with the "
            "hashes recorded then. The earlier run is integrity-checked first."
        )
        text.setWordWrap(True)
        text.setObjectName("PageSubtitle")
        card.body.addWidget(text)
        self.runs = QComboBox()
        card.body.addWidget(self.runs)
        self.reverify_button = QPushButton("Re-verify")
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
        files, _ = QFileDialog.getOpenFileNames(self, "Select evidence files")
        self.add_sources(files)

    def _add_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select evidence folder")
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
            self.banner.show_message("warning", "Add at least one evidence file or folder.")
            return
        mode = AccessMode.VERIFIED_COPY if self.with_copy.isChecked() else AccessMode.IN_PLACE
        copy_dir = self.copy_dir.path or None
        if mode is AccessMode.VERIFIED_COPY and not copy_dir:
            self.banner.show_message("warning", "Choose a folder for the working copies.")
            return
        label = self.case_label.text().strip() or None
        algorithms = self.context.settings.scan_options().algorithms

        def work(db: Database, cancel: CancellationToken, progress: Any) -> EvidenceOutcome:
            return EvidenceService(db, algorithms=algorithms).acquire(
                sources, case_label=label, mode=mode, copy_dir=copy_dir,
                cancel=cancel, progress=progress,
            )  # fmt: skip

        self._run("Hashing evidence", work)

    def start_reverify(self) -> None:
        """Start re-verification of the selected evidence run."""
        run_id = self.runs.currentData()
        if not run_id:
            self.banner.show_message("warning", "There is no evidence run to re-verify yet.")
            return

        def work(db: Database, cancel: CancellationToken, progress: Any) -> EvidenceOutcome:
            return EvidenceService(db).reverify(run_id, cancel=cancel, progress=progress)

        self._run("Re-verifying evidence", work)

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
        counts = (
            f"{s.get('verified', 0)} verified, {s.get('mismatch', 0)} mismatch, "
            f"{s.get('incomplete', 0)} incomplete"
        )
        if outcome.skipped:
            counts += f", {len(outcome.skipped)} skipped (links or unreadable paths)"
        if s.get("cancelled"):
            self.banner.show_message("warning", f"Cancelled; partial run recorded. {counts}.")
        elif s.get("mismatch"):
            self.banner.show_message("error", f"Hash mismatch found: {counts}.")
        elif s.get("incomplete") or outcome.skipped:
            self.banner.show_message("warning", f"Not every item could be verified: {counts}.")
        else:
            self.banner.show_message("success", f"All items verified: {counts}.")
        self.refresh()

    def _set_enabled(self, enabled: bool) -> None:
        self.acquire_button.setEnabled(enabled)
        self.reverify_button.setEnabled(enabled and self.runs.count() > 0)

    def _show_detail(self, current: QModelIndex, _previous: QModelIndex) -> None:
        row = current.data(ROW_ROLE) if current.isValid() else None
        self.detail.setPlainText(describe_item(row["item"]) if row else "")
