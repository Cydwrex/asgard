"""Qt stylesheet generated from the design tokens."""

from __future__ import annotations

from asgard.gui.theme.tokens import COLORS, FONT_MONO, FONT_SIZES, FONT_UI, RADIUS
from asgard.resources import resource_path


def build_stylesheet() -> str:
    """Return the application-wide QSS."""
    c = COLORS
    chevron = resource_path("branding", "chevron-down.png").as_posix()
    return f"""
* {{
    font-family: {FONT_UI};
    font-size: {FONT_SIZES["body"]}px;
    color: {c["text.primary"]};
}}
QMainWindow, QWidget#Page, QStackedWidget {{ background: {c["bg.base"]}; }}
QWidget#Sidebar {{ background: {c["brand"]}; }}
QWidget#Sidebar QLabel {{ background: transparent; }}
QLabel#AppTitle {{ color: #FFFFFF; font-size: 20px; font-weight: 700; }}
QLabel#AppSubtitle {{ color: {c["brand.muted"]}; font-size: {FONT_SIZES["small"]}px; }}
QListWidget#Nav {{ background: transparent; border: none; outline: 0; }}
QListWidget#Nav::item {{ padding: 9px 14px; border-radius: {RADIUS}px; margin: 1px 10px;
    color: {c["brand.text"]}; border-left: 3px solid transparent; }}
QListWidget#Nav::item:hover {{ background: {c["brand.raised"]}; color: #FFFFFF; }}
QListWidget#Nav::item:selected {{ background: {c["brand.raised"]}; color: #FFFFFF;
    border-left: 3px solid {c["brand.highlight"]}; font-weight: 600; }}
QListWidget#Nav::item:disabled {{ color: {c["brand.muted"]}; font-size: {FONT_SIZES["small"]}px;
    font-weight: 600; padding: 14px 14px 4px 14px; background: transparent; border: none; }}
QWidget#TopBar {{ background: {c["bg.surface"]}; border-bottom: 1px solid {c["border"]}; }}
QLabel#TopBarTitle {{ color: {c["text.secondary"]}; }}
QToolButton#TopBarButton {{ background: transparent; border: 1px solid transparent;
    border-radius: {RADIUS}px; padding: 5px 10px; color: {c["accent"]}; font-weight: 600; }}
QToolButton#TopBarButton:hover {{ background: {c["accent.soft"]}; }}
QToolButton#TopBarButton:checked {{ background: {c["accent.soft"]}; border-color: {c["accent"]}; }}
QFrame#Hero {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {c["brand"]},
    stop:1 {c["accent.hover"]}); border-radius: 10px; }}
QFrame#Hero QLabel {{ color: #FFFFFF; background: transparent; }}
QLabel#HeroTitle {{ font-size: 22px; font-weight: 700; }}
QLabel#HeroText {{ color: {c["brand.text"]}; }}
QPushButton#HeroAction {{ background: #FFFFFF; color: {c["accent"]}; border: none;
    font-weight: 600; padding: 7px 14px; }}
QPushButton#HeroAction:hover {{ background: {c["accent.soft"]}; }}
QFrame#StatCard {{ background: {c["bg.surface"]}; border: 1px solid {c["border"]};
    border-top: 3px solid {c["accent"]}; border-radius: {RADIUS}px; }}
QPushButton#ModuleTile {{ background: {c["bg.surface"]}; border: 1px solid {c["border"]};
    border-radius: 8px; padding: 12px; text-align: left; }}
QPushButton#ModuleTile:hover {{ border-color: {c["accent"]}; background: {c["accent.soft"]}; }}
QLabel#TileLetter {{ background: {c["accent"]}; color: #FFFFFF; border-radius: 16px;
    font-weight: 700; font-size: 14px; }}
QLabel#TileTitle {{ font-weight: 600; background: transparent; }}
QLabel#TileText {{ color: {c["text.secondary"]}; font-size: {FONT_SIZES["small"]}px;
    background: transparent; }}
QTabWidget::pane {{ border: 1px solid {c["border"]}; border-radius: {RADIUS}px;
    background: {c["bg.surface"]}; top: -1px; }}
QTabBar::tab {{ background: transparent; color: {c["text.secondary"]}; padding: 8px 16px;
    border: none; border-bottom: 2px solid transparent; font-weight: 600; }}
QTabBar::tab:selected {{ color: {c["accent"]}; border-bottom: 2px solid {c["accent"]}; }}
QTabBar::tab:hover {{ color: {c["text.primary"]}; }}
QLabel#Hint {{ color: {c["text.secondary"]}; font-size: {FONT_SIZES["small"]}px; }}
QLabel#PageTitle {{ font-size: {FONT_SIZES["page_title"]}px; font-weight: 600; }}
QLabel#PageSubtitle, QLabel.secondary {{ color: {c["text.secondary"]}; }}
QLabel#SectionTitle {{ font-size: {FONT_SIZES["section"]}px; font-weight: 600; }}
QFrame#Card {{ background: {c["bg.surface"]}; border: 1px solid {c["border"]};
    border-radius: {RADIUS}px; }}
QLabel#StatValue {{ font-size: 24px; font-weight: 600; }}
QLabel#StatLabel {{ color: {c["text.secondary"]}; font-size: {FONT_SIZES["small"]}px; }}
QLabel#Mono, QLineEdit#Mono, QPlainTextEdit#Mono {{ font-family: {FONT_MONO}; }}
QPushButton {{ background: {c["bg.surface"]}; border: 1px solid {c["border"]};
    border-radius: {RADIUS}px; padding: 6px 14px; }}
QPushButton:hover {{ border-color: {c["accent"]}; background: {c["accent.soft"]}; }}
QPushButton:disabled {{ color: {c["text.secondary"]}; background: {c["bg.surface"]}; }}
QPushButton#Primary {{ background: {c["accent"]}; color: {c["text.on_accent"]};
    border: 1px solid {c["accent"]}; font-weight: 600; }}
QPushButton#Primary:hover {{ background: {c["accent.hover"]}; }}
QPushButton#Primary:disabled {{ background: {c["bg.elevated"]}; color: {c["text.secondary"]};
    border-color: {c["border"]}; }}
QPushButton#Filter {{ padding: 4px 10px; }}
QPushButton#Filter:checked {{ border-color: {c["accent"]}; background: {c["bg.base"]}; }}
QLineEdit, QComboBox, QSpinBox, QPlainTextEdit {{ background: {c["bg.surface"]};
    border: 1px solid {c["border"]}; border-radius: {RADIUS}px; padding: 5px 8px; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {{
    border-color: {c["accent"]}; }}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox::down-arrow {{ image: url("{chevron}"); width: 12px; height: 12px; }}
QComboBox QAbstractItemView {{ background: {c["bg.elevated"]}; border: 1px solid {c["border"]};
    selection-background-color: {c["accent"]}; selection-color: {c["text.on_accent"]}; }}
QTableView, QTreeView {{ background: {c["bg.surface"]}; alternate-background-color: #F7F8FC;
    border: 1px solid {c["border"]}; border-radius: {RADIUS}px;
    gridline-color: {c["border"]}; font-size: {FONT_SIZES["table"]}px;
    selection-background-color: {c["accent.soft"]}; selection-color: {c["text.primary"]}; }}
QHeaderView::section {{ background: {c["bg.elevated"]}; color: {c["text.secondary"]};
    border: none; border-bottom: 1px solid {c["border"]}; padding: 6px 8px;
    font-weight: 600; }}
QProgressBar {{ background: {c["bg.surface"]}; border: 1px solid {c["border"]};
    border-radius: {RADIUS}px; height: 10px; text-align: center; }}
QProgressBar::chunk {{ background: {c["accent"]}; border-radius: {RADIUS}px; }}
QStatusBar QLabel {{ color: {c["text.secondary"]}; padding: 0 10px;
    border-left: 1px solid {c["border"]}; }}
QStatusBar {{ background: {c["bg.surface"]}; border-top: 1px solid {c["border"]};
    color: {c["text.secondary"]}; }}
QCheckBox, QRadioButton {{ background: transparent; }}
QCheckBox::indicator, QRadioButton::indicator {{ width: 14px; height: 14px;
    border: 1px solid {c["text.secondary"]}; background: {c["bg.surface"]}; }}
QCheckBox::indicator {{ border-radius: 3px; }}
QRadioButton::indicator {{ border-radius: 8px; }}
QCheckBox::indicator:checked, QRadioButton::indicator:checked {{
    background: {c["accent"]}; border-color: {c["accent"]}; }}
QCheckBox::indicator:disabled, QRadioButton::indicator:disabled {{ border-color: {c["border"]}; }}
QListWidget {{ background: {c["bg.surface"]}; border: 1px solid {c["border"]};
    border-radius: {RADIUS}px; color: {c["text.primary"]}; }}
QListWidget::item:selected {{ background: {c["bg.elevated"]}; color: {c["text.primary"]}; }}
QPushButton#BannerClose {{ padding: 2px; background: transparent; border: none; }}
QScrollBar:vertical {{ background: {c["bg.base"]}; width: 10px; }}
QScrollBar::handle:vertical {{ background: {c["border"]}; border-radius: 5px; min-height: 24px; }}
QScrollBar:horizontal {{ background: {c["bg.base"]}; height: 10px; }}
QScrollBar::handle:horizontal {{ background: {c["border"]}; border-radius: 5px; min-width: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: none; }}
QSplitter::handle {{ background: {c["border"]}; }}
QToolTip {{ background: {c["bg.elevated"]}; color: {c["text.primary"]};
    border: 1px solid {c["border"]}; }}
"""
