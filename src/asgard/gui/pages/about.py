"""About page (opened from the top bar). Its full text is written last."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QVBoxLayout, QWidget

from asgard import APP_NAME, __version__
from asgard.gui.context import AppContext
from asgard.gui.i18n import tr
from asgard.gui.icons import logo_pixmap
from asgard.gui.pages.base import Page
from asgard.gui.widgets import Card

REPOSITORY_URL = "https://github.com/Cydwrex/asgard"


class AboutPage(Page):
    """Name, version, licence and project link."""

    title = "About"
    subtitle = "About this application."

    def __init__(self, context: AppContext, parent: QWidget | None = None) -> None:
        super().__init__(context, parent)
        card = Card()
        row = QHBoxLayout()
        row.setSpacing(24)
        logo = QLabel()
        logo.setPixmap(logo_pixmap(128))
        logo.setAlignment(Qt.AlignmentFlag.AlignTop)
        row.addWidget(logo)
        text = QVBoxLayout()
        name = QLabel(APP_NAME)
        name.setObjectName("PageTitle")
        full = QLabel(tr("Digital Forensics & Software Integrity Analyzer"))
        full.setObjectName("SectionTitle")
        self.version_label = QLabel(tr("Version {version}", version=__version__))
        licence = QLabel(tr("Licence: MIT"))
        anchor = f'<a href="{REPOSITORY_URL}">{REPOSITORY_URL}</a>'
        link = QLabel(anchor)
        link.setOpenExternalLinks(True)
        self.pending = QLabel(tr("More information about the project will be added here."))
        self.pending.setObjectName("Hint")
        for widget in (name, full, self.version_label, licence, link, self.pending):
            text.addWidget(widget)
        text.addStretch(1)
        row.addLayout(text, 1)
        card.body.addLayout(row)
        self.layout_.addWidget(card)
        self.layout_.addStretch(1)
