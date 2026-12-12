"""Qt stylesheet generated from the design tokens."""

from __future__ import annotations

from asgard.gui.theme.tokens import COLORS, FONT_MONO, FONT_SIZES, FONT_UI, RADIUS


def build_stylesheet() -> str:
    """Return the application-wide QSS."""
    c = COLORS
    return f"""
* {{
    font-family: {FONT_UI};
    font-size: {FONT_SIZES["body"]}px;
    color: {c["text.primary"]};
}}
QMainWindow, QWidget#Page, QStackedWidget {{ background: {c["bg.base"]}; }}
QWidget#Sidebar {{ background: {c["bg.surface"]}; border-right: 1px solid {c["border"]}; }}
QLabel#AppTitle {{ font-size: 18px; font-weight: 600; padding: 16px 16px 8px 16px; }}
QLabel#AppSubtitle {{ color: {c["text.secondary"]}; font-size: {FONT_SIZES["small"]}px;
    padding: 0 16px 12px 16px; }}
QListWidget#Nav {{ background: transparent; border: none; outline: 0; }}
QListWidget#Nav::item {{ padding: 9px 16px; border-radius: {RADIUS}px; margin: 1px 8px;
    color: {c["text.secondary"]}; }}
QListWidget#Nav::item:hover {{ background: {c["bg.elevated"]}; color: {c["text.primary"]}; }}
QListWidget#Nav::item:selected {{ background: {c["bg.elevated"]}; color: {c["text.primary"]};
    border-left: 3px solid {c["accent"]}; }}
QLabel#PageTitle {{ font-size: {FONT_SIZES["page_title"]}px; font-weight: 600; }}
QLabel#PageSubtitle, QLabel.secondary {{ color: {c["text.secondary"]}; }}
QLabel#SectionTitle {{ font-size: {FONT_SIZES["section"]}px; font-weight: 600; }}
QFrame#Card {{ background: {c["bg.surface"]}; border: 1px solid {c["border"]};
    border-radius: {RADIUS}px; }}
QLabel#StatValue {{ font-size: 24px; font-weight: 600; }}
QLabel#StatLabel {{ color: {c["text.secondary"]}; font-size: {FONT_SIZES["small"]}px; }}
QLabel#Mono, QLineEdit#Mono, QPlainTextEdit#Mono {{ font-family: {FONT_MONO}; }}
QPushButton {{ background: {c["bg.elevated"]}; border: 1px solid {c["border"]};
    border-radius: {RADIUS}px; padding: 6px 14px; }}
QPushButton:hover {{ border-color: {c["accent"]}; }}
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
QComboBox QAbstractItemView {{ background: {c["bg.elevated"]}; border: 1px solid {c["border"]};
    selection-background-color: {c["accent"]}; selection-color: {c["text.on_accent"]}; }}
QTableView, QTreeView {{ background: {c["bg.surface"]}; alternate-background-color: #1A2028;
    border: 1px solid {c["border"]}; border-radius: {RADIUS}px;
    gridline-color: {c["border"]}; font-size: {FONT_SIZES["table"]}px;
    selection-background-color: {c["bg.elevated"]}; selection-color: {c["text.primary"]}; }}
QHeaderView::section {{ background: {c["bg.elevated"]}; color: {c["text.secondary"]};
    border: none; border-bottom: 1px solid {c["border"]}; padding: 6px 8px;
    font-weight: 600; }}
QProgressBar {{ background: {c["bg.surface"]}; border: 1px solid {c["border"]};
    border-radius: {RADIUS}px; height: 10px; text-align: center; }}
QProgressBar::chunk {{ background: {c["accent"]}; border-radius: {RADIUS}px; }}
QStatusBar {{ background: {c["bg.surface"]}; border-top: 1px solid {c["border"]};
    color: {c["text.secondary"]}; }}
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
