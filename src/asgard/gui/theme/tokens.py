"""Design tokens: light theme built on the Asgard logo's navy (#000060) and white.

Colour never carries meaning alone: every status has a colour, a symbol and a
text label. Contrast of every pair is checked by the test suite (WCAG AA:
text >= 4.5:1, status colours on surfaces >= 3:1).
"""

from __future__ import annotations

from dataclasses import dataclass

from asgard.gui.i18n import tr

COLORS: dict[str, str] = {
    "bg.base": "#F3F5FA",
    "bg.surface": "#FFFFFF",
    "bg.elevated": "#E8ECF6",
    "border": "#D3D9E8",
    "text.primary": "#0B1035",
    "text.secondary": "#4A5372",
    "text.on_accent": "#FFFFFF",
    "accent": "#000060",
    "accent.hover": "#1C2490",
    "accent.soft": "#E6E9FA",
    # navy sidebar and hero band
    "brand": "#000060",
    "brand.raised": "#14147A",
    "brand.text": "#C3C8EE",
    "brand.muted": "#8E95CF",
    "brand.highlight": "#8FA8FF",
}

FONT_UI = '"Inter", "Segoe UI", "Ubuntu", "Noto Sans", "DejaVu Sans", sans-serif'
FONT_MONO = '"JetBrains Mono", "Cascadia Mono", "Consolas", "DejaVu Sans Mono", monospace'
FONT_SIZES = {"page_title": 22, "section": 16, "body": 13, "table": 12, "small": 11}
RADIUS = 6
SPACING = 8


@dataclass(frozen=True, slots=True)
class StatusStyle:
    """Visual identity of a status value."""

    label: str
    color: str
    symbol: str


STATUS_STYLES: dict[str, StatusStyle] = {
    # change types
    "added": StatusStyle("Added", "#116B2E", "+"),
    "modified": StatusStyle("Modified", "#8A5300", "✎"),
    "deleted": StatusStyle("Deleted", "#B4232C", "−"),
    "metadata_changed": StatusStyle("Metadata Changed", "#6A35C2", "◆"),
    "unchanged": StatusStyle("Unchanged", "#545D74", "✓"),
    "error": StatusStyle("Error", "#A3195F", "!"),
    # run statuses
    "running": StatusStyle("Running", "#1F45C4", "▶"),
    "completed": StatusStyle("Completed", "#116B2E", "✓"),
    "completed_with_errors": StatusStyle("Completed with errors", "#8A5300", "!"),
    "cancelled": StatusStyle("Cancelled", "#545D74", "■"),
    "failed": StatusStyle("Failed", "#B4232C", "✕"),
    # integrity
    "verified": StatusStyle("Verified", "#116B2E", "✓"),
    "mismatch": StatusStyle("Mismatch", "#B4232C", "✕"),
    "incomplete": StatusStyle("Incomplete", "#8A5300", "!"),
    # signatures
    "valid": StatusStyle("Valid", "#116B2E", "✓"),
    "not_signed": StatusStyle("Not signed", "#545D74", "○"),
    "invalid_digest": StatusStyle("Modified after signing", "#B4232C", "✕"),
    "untrusted": StatusStyle("Untrusted", "#8A5300", "!"),
    "invalid": StatusStyle("Invalid", "#B4232C", "✕"),
    "unsupported": StatusStyle("Unsupported", "#8A5300", "?"),
    "not_pe": StatusStyle("Not a PE file", "#545D74", "•"),
    "revoked": StatusStyle("Revoked certificate", "#B4232C", "✕"),
    # risk levels
    "low": StatusStyle("Low", "#116B2E", "✓"),
    "medium": StatusStyle("Medium", "#8A5300", "!"),
    "high": StatusStyle("High", "#B4232C", "▲"),
    "unknown": StatusStyle("Unknown", "#545D74", "?"),
    # folder monitoring
    "waiting": StatusStyle("Watching", "#1F45C4", "◉"),
    "checking": StatusStyle("Checking…", "#1F45C4", "▶"),
    "changes_found": StatusStyle("Changes found", "#B4232C", "!"),
    "unavailable": StatusStyle("Folder not reachable", "#8A5300", "?"),
    "paused": StatusStyle("Paused", "#545D74", "■"),
    # YARA
    "matched": StatusStyle("Rule matched", "#8A5300", "!"),
    "no_match": StatusStyle("No match", "#545D74", "○"),
    "not_scanned": StatusStyle("Not scanned", "#545D74", "↷"),
    # read status
    "ok": StatusStyle("OK", "#116B2E", "✓"),
    "skipped_symlink": StatusStyle("Skipped (link)", "#545D74", "↷"),
    "skipped_special": StatusStyle("Skipped (special)", "#545D74", "↷"),
}


def status_style(key: str) -> StatusStyle:
    """Style for a status value with its label in the active language.

    Unknown values get a neutral style with their own name.
    """
    style = STATUS_STYLES.get(key)
    if style is None:
        return StatusStyle(key.replace("_", " ").title(), "#545D74", "•")
    return StatusStyle(tr(style.label), style.color, style.symbol)


def _channel(value: int) -> float:
    c = value / 255
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def relative_luminance(hex_color: str) -> float:
    """WCAG relative luminance of ``#RRGGBB``."""
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def contrast_ratio(foreground: str, background: str) -> float:
    """WCAG contrast ratio between two colours (1.0 to 21.0)."""
    a, b = relative_luminance(foreground), relative_luminance(background)
    lighter, darker = max(a, b), min(a, b)
    return (lighter + 0.05) / (darker + 0.05)
