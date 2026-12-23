"""Folder Monitoring page: watch folders and see what changed."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QModelIndex
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QWidget,
)

from asgard.core.progress import CancellationToken
from asgard.gui.context import AppContext
from asgard.gui.explain import monitor_counts, monitor_message, section
from asgard.gui.i18n import N_, tr
from asgard.gui.models import ROW_ROLE, Column, RowTableModel
from asgard.gui.pages.base import Page, make_table
from asgard.gui.widgets import Card, JobProgressPanel, PathPicker, badge_text
from asgard.services.monitor_service import (
    DEFAULT_INTERVAL_MINUTES,
    INTERVALS_MINUTES,
    MonitorCheck,
    MonitorService,
)
from asgard.storage.database import Database
from asgard.storage.repositories import MonitorRow

MAX_LISTED = 500

LIMITS_NOTE = N_(
    "Asgard records the folder now and compares its content at every interval, as long as Asgard "
    "is open. You are told about modified, deleted and new files once, not at every check. "
    "Changes of only time stamps or permissions are not reported here."
)


def interval_text(minutes: int) -> str:
    """``Every 15 minutes`` / ``Every 6 hours``."""
    if minutes == 1:
        return tr("Every minute")
    if minutes < 60:
        return tr("Every {count} minutes", count=minutes)
    if minutes == 60:
        return tr("Every hour")
    if minutes == 1440:
        return tr("Once a day")
    return tr("Every {count} hours", count=minutes // 60)


def monitor_state(monitor: MonitorRow, checking_id: int | None) -> str:
    """Status key shown for a monitor."""
    if monitor.id == checking_id:
        return "checking"
    if not monitor.enabled:
        return "paused"
    return monitor.last_status or "waiting"


class MonitoringPage(Page):
    """Add folders, see their state, accept or investigate changes."""

    title = "Folder Monitoring"
    subtitle = "Checks chosen folders at regular intervals and tells you when files change."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        card = Card(tr("Watch a folder"))
        row = QHBoxLayout()
        self.path = PathPicker(tr("Folder to watch"), allow_file=False)
        self.interval = QComboBox()
        for minutes in INTERVALS_MINUTES:
            self.interval.addItem(interval_text(minutes), minutes)
        self.interval.setCurrentIndex(self.interval.findData(DEFAULT_INTERVAL_MINUTES))
        self.add_button = QPushButton(tr("Start watching"))
        self.add_button.setObjectName("Primary")
        self.add_button.clicked.connect(self.add)
        row.addWidget(self.path, 1)
        row.addWidget(self.interval)
        row.addWidget(self.add_button)
        card.body.addLayout(row)
        note = QLabel(tr(LIMITS_NOTE))
        note.setWordWrap(True)
        note.setObjectName("PageSubtitle")
        card.body.addWidget(note)
        self.layout_.addWidget(card)

        self.progress = JobProgressPanel()
        self.progress.cancel_requested.connect(self.context.cancel_job)
        self.layout_.addWidget(self.progress)

        actions = QHBoxLayout()
        self.check_button = QPushButton(tr("Check now"))
        self.check_button.clicked.connect(self.check_now)
        self.accept_button = QPushButton(tr("Accept changes"))
        self.accept_button.setToolTip(
            tr("Records the folder as it is now; from then on only new changes are reported.")
        )
        self.accept_button.clicked.connect(self.accept)
        self.pause_button = QPushButton(tr("Pause"))
        self.pause_button.clicked.connect(self.toggle_pause)
        self.remove_button = QPushButton(tr("Stop watching"))
        self.remove_button.setToolTip(tr("Recorded analyses stay in Analysis History."))
        self.remove_button.clicked.connect(self.remove)
        for button in (
            self.check_button, self.accept_button, self.pause_button, self.remove_button,
        ):  # fmt: skip
            actions.addWidget(button)
        actions.addStretch(1)
        self.layout_.addLayout(actions)

        self.model = RowTableModel(
            [
                Column("root_path", tr("Folder"), "mono"),
                Column("state", tr("Status"), "status"),
                Column("changes", tr("Changes")),
                Column("interval", tr("Interval")),
                Column("last_checked", tr("Last check (UTC)")),
            ]
        )
        self.table = make_table()
        self.table.setSortingEnabled(False)
        self.table.setModel(self.model)
        self.table.setColumnWidth(0, 280)
        self.table.setColumnWidth(1, 170)
        self.table.setColumnWidth(2, 180)
        self.table.setColumnWidth(3, 120)
        self.table.selectionModel().currentRowChanged.connect(self._selected)
        self.detail = QPlainTextEdit()
        self.detail.setObjectName("Mono")
        self.detail.setReadOnly(True)
        self.detail.setPlaceholderText(tr("Select a folder to see what changed in it."))
        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        self.layout_.addWidget(splitter, 1)

        self.context.job_started.connect(lambda _t: self._update_buttons())
        self.context.job_finished.connect(self._update_buttons)
        self.context.monitoring.state_changed.connect(self._state_changed)
        self.context.monitoring.checked.connect(self.show_check)
        self._update_buttons()

    # ------------------------------------------------------------------ list

    def _state_changed(self) -> None:
        if self.isVisible():
            self.refresh()

    def refresh(self) -> None:
        """Reload the list, keeping the selected folder."""
        selected = self.selected()
        with self.context.open_database() as db:
            monitors = MonitorService(db).monitors()
        checking = self.context.monitoring.checking_id
        self.model.set_rows(
            [
                {
                    "root_path": m.root_path,
                    "state": monitor_state(m, checking),
                    "changes": monitor_counts(m.last_counts) or None,
                    "interval": interval_text(m.interval_minutes),
                    "last_checked": (m.last_checked_at or "")[:19].replace("T", " ") or None,
                    "monitor": m,
                }
                for m in monitors
            ]
        )
        ids = [m.id for m in monitors]
        if selected is not None and selected.id in ids:
            self.table.selectRow(ids.index(selected.id))
        elif ids:
            self.table.selectRow(0)
        else:
            self.detail.clear()
        self._update_buttons()

    def selected(self) -> MonitorRow | None:
        """The monitor of the selected row."""
        index = self.table.currentIndex()
        row = index.data(ROW_ROLE) if index.isValid() else None
        return row["monitor"] if row else None

    def _selected(self, _current: QModelIndex, _previous: QModelIndex) -> None:
        self._update_buttons()
        monitor = self.selected()
        self.detail.setPlainText("" if monitor is None else self.describe(monitor))

    def _update_buttons(self) -> None:
        monitor = self.selected()
        busy = self.context.busy
        self.add_button.setEnabled(not busy)
        self.check_button.setEnabled(monitor is not None)
        self.accept_button.setEnabled(
            monitor is not None and not busy and monitor.last_status == "changes_found"
        )
        self.pause_button.setEnabled(monitor is not None)
        paused = monitor is not None and not monitor.enabled
        self.pause_button.setText(tr("Resume") if paused else tr("Pause"))
        self.remove_button.setEnabled(monitor is not None)

    def describe(self, monitor: MonitorRow) -> str:
        """Detail text: state, and each current difference."""
        state = monitor.last_status or "waiting"
        lines = [
            tr("Folder: {value}", value=monitor.root_path),
            tr("Status: {value}", value=badge_text(state if monitor.enabled else "paused")),
            tr("Watched since: {value} UTC",
               value=monitor.created_at[:19].replace("T", " ")),
            "",
        ]  # fmt: skip
        if state in ("unavailable", "failed"):
            text = monitor_message(state, monitor.last_counts, monitor.root_path)
            lines += section(tr("Problem"), [text])
        with self.context.open_database() as db:
            changes = MonitorService(db).changes(monitor)
        if changes:
            listed = [f"{badge_text(c.change_type.value)}  {c.rel_path}" for c in changes]
            if len(listed) > MAX_LISTED:
                more = tr("... and {count} more", count=len(listed) - MAX_LISTED)
                listed = [*listed[:MAX_LISTED], more]
            lines += section(tr("Different from the recorded state"), listed)
            lines += section(
                tr("What to do"),
                [
                    tr(
                        "If you expected these changes, press 'Accept changes'. If not, open the "
                        "analysis {id} in Analysis History or create a report from it.",
                        id=monitor.last_run_id,
                    )
                ],
            )
        elif state == "unchanged":
            lines.append(tr("No differences from the recorded state."))
        return "\n".join(lines).rstrip()

    # --------------------------------------------------------------- actions

    def _service(self, db: Database) -> MonitorService:
        s = self.context.settings
        return MonitorService(db, None, s.scan_options(), s.compare_options())

    def add(self) -> None:
        """Record the folder and start watching it."""
        folder, minutes = self.path.path, int(self.interval.currentData())
        if not folder:
            self.banner.show_message("warning", tr("Choose a folder first."))
            return

        def work(db: Database, cancel: CancellationToken, progress: Any) -> int | None:
            return self._service(db).add(folder, minutes, cancel=cancel, progress=progress)

        def done(monitor_id: int | None) -> None:
            if monitor_id is None:
                self.banner.show_message("warning", tr("Cancelled; the folder is not watched."))
                return
            self.path.set_path("")
            with self.context.open_database() as db:
                unreadable = MonitorService(db).unreadable(monitor_id)
            if unreadable:
                self.banner.show_message(
                    "warning",
                    tr(
                        "The folder is watched now, except {count} entries that cannot be read.",
                        count=unreadable,
                    ),
                )
            else:
                self.banner.show_message("success", tr("The folder is watched now."))

        self._run(tr("Recording the folder"), work, done)

    def accept(self) -> None:
        """Make the present state the new normal."""
        monitor = self.selected()
        if monitor is None:
            return
        monitor_id = monitor.id

        def work(db: Database, cancel: CancellationToken, progress: Any) -> bool:
            return self._service(db).accept(monitor_id, cancel=cancel, progress=progress)

        def done(accepted: bool) -> None:
            if accepted:
                self.banner.show_message(
                    "success", tr("Changes accepted; the present state is the new normal.")
                )

        self._run(tr("Recording the folder"), work, done)

    def _run(self, title: str, work: Any, done: Any) -> None:
        self.banner.hide()
        self.progress.start(title)
        job = self.context.run_job(title, work)
        job.signals.progress.connect(self.progress.update_progress)
        job.signals.succeeded.connect(done)
        job.signals.failed.connect(lambda msg: self.banner.show_message("error", msg))
        job.signals.finished.connect(self.progress.stop)
        job.signals.finished.connect(self.context.monitoring.reload)

    def check_now(self) -> None:
        """Check the selected folder now."""
        monitor = self.selected()
        if monitor is not None:
            self.context.monitoring.check_now(monitor.id)

    def toggle_pause(self) -> None:
        """Pause or resume the selected folder."""
        monitor = self.selected()
        if monitor is not None:
            with self.context.open_database() as db:
                MonitorService(db).set_enabled(monitor.id, not monitor.enabled)
            self.context.monitoring.reload()
            self.refresh()

    def remove(self) -> None:
        """Stop watching the selected folder."""
        monitor = self.selected()
        if monitor is not None:
            with self.context.open_database() as db:
                MonitorService(db).remove(monitor.id)
            self.context.monitoring.reload()
            self.refresh()

    def show_check(self, check: MonitorCheck) -> None:
        """Show news from a check in the page's banner."""
        if not check.is_news:
            return
        kind = "success" if check.status.value == "unchanged" else "warning"
        text = monitor_message(check.status.value, check.counts, check.monitor.root_path)
        if check.detail:
            text += f" {check.detail}"
        self.banner.show_message(kind, text)
