"""Design tokens from the phase 1 design system.

Colour never carries meaning alone: every status has a colour, a symbol and a
text label. Contrast of every pair is checked by the test suite (WCAG AA:
text >= 4.5:1, status colours on surfaces >= 3:1).
"""

from __future__ import annotations

from dataclasses import dataclass

COLORS: dict[str, str] = {
    "bg.base": "#0E1116",
    "bg.surface": "#161B22",
    "bg.elevated": "#1F2630",
    "border": "#2D3540",
    "text.primary": "#E6EAF0",
    "text.secondary": "#98A2B3",
    "text.on_accent": "#0E1116",
    "accent": "#4C8DFF",
    "accent.hover": "#6FA3FF",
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
    "added": StatusStyle("Added", "#3FB950", "+"),
    "modified": StatusStyle("Modified", "#E3B341", "✎"),
    "deleted": StatusStyle("Deleted", "#F85149", "−"),
    "metadata_changed": StatusStyle("Metadata Changed", "#A371F7", "◆"),
    "unchanged": StatusStyle("Unchanged", "#8B949E", "✓"),
    "error": StatusStyle("Error", "#F778BA", "!"),
    # run statuses
    "running": StatusStyle("Running", "#4C8DFF", "▶"),
    "completed": StatusStyle("Completed", "#3FB950", "✓"),
    "completed_with_errors": StatusStyle("Completed with errors", "#E3B341", "!"),
    "cancelled": StatusStyle("Cancelled", "#8B949E", "■"),
    "failed": StatusStyle("Failed", "#F85149", "✕"),
    # integrity
    "verified": StatusStyle("Verified", "#3FB950", "✓"),
    "mismatch": StatusStyle("Mismatch", "#F85149", "✕"),
    "incomplete": StatusStyle("Incomplete", "#E3B341", "!"),
    # signatures
    "valid": StatusStyle("Valid", "#3FB950", "✓"),
    "not_signed": StatusStyle("Not signed", "#8B949E", "○"),
    "invalid_digest": StatusStyle("Modified after signing", "#F85149", "✕"),
    "untrusted": StatusStyle("Untrusted", "#E3B341", "!"),
    "invalid": StatusStyle("Invalid", "#F85149", "✕"),
    "unsupported": StatusStyle("Unsupported", "#E3B341", "?"),
    "not_pe": StatusStyle("Not a PE file", "#8B949E", "•"),
    # YARA
    "matched": StatusStyle("Rule matched", "#E3B341", "!"),
    "no_match": StatusStyle("No match", "#8B949E", "○"),
    "not_scanned": StatusStyle("Not scanned", "#8B949E", "↷"),
    # read status
    "ok": StatusStyle("OK", "#3FB950", "✓"),
    "skipped_symlink": StatusStyle("Skipped (link)", "#8B949E", "↷"),
    "skipped_special": StatusStyle("Skipped (special)", "#8B949E", "↷"),
}


def status_style(key: str) -> StatusStyle:
    """Style for a status value; unknown values get a neutral style with their own name."""
    return STATUS_STYLES.get(key, StatusStyle(key.replace("_", " ").title(), "#98A2B3", "•"))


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
