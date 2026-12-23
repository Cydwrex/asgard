"""Application-wide state shared by pages: settings, database path, running job."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, Signal

from asgard.config.settings import Settings, SettingsStore
from asgard.gui.monitoring import MonitorController
from asgard.gui.workers import JobFunction, ServiceJob, start_job
from asgard.storage.database import Database


class AppContext(QObject):
    """Holds settings and runs at most one analysis job at a time."""

    data_changed = Signal()  # a run finished: pages refresh their lists
    settings_changed = Signal()
    language_changed = Signal(str)  # new language code; the window is rebuilt
    job_started = Signal(str)  # title
    job_finished = Signal()

    def __init__(self, store: SettingsStore, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.store = store
        self.settings: Settings = store.load()
        self.current_job: ServiceJob | None = None
        self._ensure_database()
        self.monitoring = MonitorController(self)

    # --------------------------------------------------------------- settings

    @property
    def database_path(self) -> str:
        """Path of the analysis database."""
        return self.settings.database_path

    def _ensure_database(self) -> None:
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        Database(self.database_path).close()  # create file and apply migrations

    def update_settings(self, settings: Settings) -> None:
        """Validate, persist and broadcast new settings."""
        self.store.save(settings)
        old_language = self.settings.language
        self.settings = settings.validated()
        self._ensure_database()
        self.settings_changed.emit()
        self.monitoring.reload()  # another database has its own monitored folders
        self.data_changed.emit()
        if self.settings.language != old_language:
            self.language_changed.emit(self.settings.language)

    def open_database(self) -> Database:
        """Connection for the GUI thread (reads and short writes only)."""
        return Database(self.database_path)

    # -------------------------------------------------------------------- jobs

    @property
    def busy(self) -> bool:
        """True while a job is running."""
        return self.current_job is not None

    def run_job(self, title: str, function: JobFunction) -> ServiceJob:
        """Start ``function`` in the background. Only one job runs at a time."""
        if self.current_job is not None:
            raise RuntimeError("another analysis is still running")
        job = ServiceJob(self.database_path, function)
        job.signals.finished.connect(self._on_finished)
        self.current_job = job
        self.job_started.emit(title)
        start_job(job)
        return job

    def cancel_job(self) -> None:
        """Request cancellation of the running job."""
        if self.current_job is not None:
            self.current_job.cancel()

    def _on_finished(self) -> None:
        self.current_job = None
        self.job_finished.emit()
        self.data_changed.emit()
