"""PDF export with ReportLab (no Qt needed).

Fonts: a Unicode TrueType font installed on the system is used when one is
found (DejaVu or Liberation on Linux, Segoe UI / Arial and Consolas on
Windows), so paths with Turkish or other non-Latin-1 characters print
correctly. Without one, the PDF falls back to the built-in Helvetica/Courier
fonts, replaces characters they cannot show with ``?`` and says so on the
first page.

Very large tables are cut at :data:`MAX_PDF_ROWS` rows with a note; the JSON
and CSV exports always contain every row.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    KeepTogether,
    LongTable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    TableStyle,
)

from asgard.reporting.report_model import Report, Table
from asgard.resources import font_path

MAX_PDF_ROWS = 5000

_WINDOWS_FONTS = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
# (regular, bold, mono) candidates, first complete set wins.
_FONT_SETS: tuple[tuple[str, str, str], ...] = (
    # Bundled Inter / JetBrains Mono first: the same PDF on every system.
    (str(font_path("regular")), str(font_path("bold")), str(font_path("mono"))),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
    ("/usr/share/fonts/dejavu/DejaVuSans.ttf",
     "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
     "/usr/share/fonts/dejavu/DejaVuSansMono.ttf"),
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
     "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf"),
    (os.path.join(_WINDOWS_FONTS, "segoeui.ttf"), os.path.join(_WINDOWS_FONTS, "segoeuib.ttf"),
     os.path.join(_WINDOWS_FONTS, "consola.ttf")),
    (os.path.join(_WINDOWS_FONTS, "arial.ttf"), os.path.join(_WINDOWS_FONTS, "arialbd.ttf"),
     os.path.join(_WINDOWS_FONTS, "cour.ttf")),
)  # fmt: skip

INK = colors.HexColor("#1F2328")
MUTED = colors.HexColor("#59636E")
RULE = colors.HexColor("#D1D9E0")
HEAD_BG = colors.HexColor("#F6F8FA")
STATUS_INK = {  # print-friendly variants of the UI status colours
    "verified": "#1A7F37", "completed": "#1A7F37", "added": "#1A7F37",
    "modified": "#9A6700", "metadata_changed": "#8250DF", "completed_with_errors": "#9A6700",
    "deleted": "#CF222E", "mismatch": "#CF222E", "failed": "#CF222E", "error": "#CF222E",
    "incomplete": "#9A6700", "cancelled": "#59636E",
}  # fmt: skip


@dataclass(frozen=True, slots=True)
class FontSet:
    """Fonts used for one PDF and whether they cover Unicode."""

    regular: str
    bold: str
    mono: str
    unicode: bool


def find_fonts(candidates: Iterable[tuple[str, str, str]] = _FONT_SETS) -> FontSet:
    """Register the first complete TrueType set found, else use built-in fonts."""
    for regular, bold, mono in candidates:
        if all(os.path.isfile(p) for p in (regular, bold, mono)):
            if "AsgardSans" in pdfmetrics.getRegisteredFontNames():
                return FontSet("AsgardSans", "AsgardSans-Bold", "AsgardMono", True)
            try:
                # Load all three first so a broken file cannot leave a mixed set registered.
                loaded = [
                    TTFont(name, path)
                    for name, path in (
                        ("AsgardSans", regular),
                        ("AsgardSans-Bold", bold),
                        ("AsgardMono", mono),
                    )
                ]
            except Exception:  # a broken font file must not stop the report
                continue
            for font in loaded:
                pdfmetrics.registerFont(font)
            return FontSet("AsgardSans", "AsgardSans-Bold", "AsgardMono", True)
    return FontSet("Helvetica", "Helvetica-Bold", "Courier", False)


class _Writer:
    def __init__(self, fonts: FontSet) -> None:
        self.fonts = fonts
        self.replaced = False
        regular, bold = fonts.regular, fonts.bold
        self.h1 = _style("h1", bold, 16, 20, space_after=2)
        self.h2 = _style("h2", bold, 11.5, 15, space_before=10, space_after=4)
        self.body = _style("body", regular, 8.5, 11)
        self.muted = _style("muted", regular, 8, 10.5, colour=MUTED)
        self.cell = _style("cell", regular, 7.2, 9)
        self.mono = _style("mono", fonts.mono, 6.6, 8.4, wrap_anywhere=True)
        self.head = _style("head", bold, 7.2, 9)

    def text(self, value: Any) -> str:
        if value is None:
            return "-"
        if isinstance(value, bool):
            value = "yes" if value else "no"
        elif isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True)
        text = str(value)
        if not self.fonts.unicode:
            safe = text.encode("latin-1", "replace").decode("latin-1")
            if safe != text:
                self.replaced = True
            text = safe
        return escape(text)

    def para(self, value: Any, style: ParagraphStyle) -> Paragraph:
        return Paragraph(self.text(value), style)

    def status(self, value: Any) -> Paragraph:
        colour = STATUS_INK.get(str(value))
        text = self.text(value)
        if colour:
            text = f'<font color="{colour}"><b>{text}</b></font>'
        return Paragraph(text, self.cell)

    def key_values(self, title: str, values: dict[str, Any], width: float) -> list[Any]:
        if not values:
            return []
        rows = [
            [self.para(k, self.head),
             self.status(v) if k == "status" else self.para(v, self._style_for(k, v))]
            for k, v in values.items()
        ]  # fmt: skip
        table = LongTable(rows, colWidths=[42 * mm, width - 42 * mm])
        table.setStyle(_grid(header=False))
        return [Paragraph(escape(title), self.h2), table]

    def _style_for(self, key: str, value: Any) -> ParagraphStyle:
        mono_hint = ("hash", "digest", "sha", "path", "run_id", "target")
        return self.mono if any(h in key for h in mono_hint) else self.cell

    def table(self, table: Table, width: float) -> list[Any]:
        cols = list(table.columns)
        out: list[Any] = [Paragraph(escape(table.title), self.h2)]
        rows = list(table.rows)
        if not rows:
            out.append(Paragraph("No entries.", self.muted))
            return out
        shown = rows[:MAX_PDF_ROWS]
        data: list[list[Any]] = [[self.para(label, self.head) for _, label in cols]]
        for row in shown:
            cells: list[Any] = []
            for key, _ in cols:
                value = row.get(key)
                if key in ("status", "result", "change_type", "integrity_status"):
                    cells.append(self.status(value))
                else:
                    cells.append(self.para(value, self.mono if key in table.mono else self.cell))
            data.append(cells)
        t = LongTable(data, colWidths=_widths(cols, table.wide, width), repeatRows=1)
        t.setStyle(_grid(header=True))
        out.append(t)
        notes = [table.note] if table.note else []
        if len(rows) > len(shown):
            notes.append(
                f"Showing the first {len(shown)} of {len(rows)} rows; "
                "the JSON and CSV exports contain every row."
            )
        out.extend(Paragraph(self.text(n), self.muted) for n in notes)
        return out


def _style(
    name: str,
    font: str,
    size: float,
    leading: float,
    *,
    colour: colors.Color = INK,
    space_before: float = 0,
    space_after: float = 0,
    wrap_anywhere: bool = False,
) -> ParagraphStyle:
    style = ParagraphStyle(
        name, fontName=font, fontSize=size, leading=leading, textColor=colour,
        alignment=TA_LEFT, spaceBefore=space_before, spaceAfter=space_after,
    )  # fmt: skip
    if wrap_anywhere:  # long hashes and paths break at any character
        style.wordWrap = "CJK"
    return style


def _widths(cols: Sequence[tuple[str, str]], wide: frozenset[str], width: float) -> list[float]:
    weights = [3.0 if key in wide else 1.0 for key, _ in cols]
    total = sum(weights)
    return [width * w / total for w in weights]


def _grid(*, header: bool) -> TableStyle:
    style: list[Any] = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]
    if header:
        style += [
            ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
            ("LINEBELOW", (0, 0), (-1, 0), 0.6, MUTED),
        ]
    else:
        style += [("BACKGROUND", (0, 0), (0, -1), HEAD_BG)]
    return TableStyle(style)


def write_pdf(
    report: Report, path: str | os.PathLike[str], *, fonts: FontSet | None = None
) -> FontSet:
    """Render ``report`` to a landscape A4 PDF; returns the fonts that were used."""
    fonts = fonts or find_fonts()
    w = _Writer(fonts)
    page = landscape(A4)
    margin = 14 * mm
    width = page[0] - 2 * margin
    story: list[Any] = [
        Paragraph(w.text(report.title), w.h1),
        Paragraph(
            w.text(
                f"Generated {report.generated_at} UTC by {report.generated_by} · "
                f"Asgard {report.app_version}"
            ),
            w.muted,
        ),
        Spacer(1, 4),
        Paragraph(f"<b>{w.text(report.disclaimer)}</b>", w.body),
    ]
    story += w.key_values("Analysis", dict(report.run), width)
    story += w.key_values("Summary", dict(report.summary), width)
    story += w.table(report.findings, width)
    for extra in report.extra_tables:
        story += w.table(extra, width)
    story += w.table(report.timeline, width)
    story += w.key_values("Parameters", dict(report.parameters), width)
    story += w.key_values("Environment", dict(report.environment), width)
    chain = w.key_values("Audit chain head at generation", dict(report.chain_head), width)
    story.append(KeepTogether(chain))
    story.append(Paragraph("Notes and platform limitations", w.h2))
    story += [Paragraph("• " + w.text(n), w.body) for n in report.notes]
    if w.replaced:
        story.insert(
            3,
            Paragraph(
                "No Unicode font was found on this system: characters outside Latin-1 are "
                "shown as '?'. The JSON export contains the exact values.",
                w.muted,
            ),
        )

    def footer(canvas: Canvas, doc: Any) -> None:
        canvas.saveState()
        canvas.setFont(fonts.regular, 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(margin, 8 * mm, w.text(f"Asgard report · run {report.run_id}"))
        canvas.drawRightString(page[0] - margin, 8 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        os.fspath(path), pagesize=page, leftMargin=margin, rightMargin=margin,
        topMargin=margin, bottomMargin=14 * mm, title=report.title, author="Asgard",
        subject=f"Analysis run {report.run_id}", creator=f"Asgard {report.app_version}",
    )  # fmt: skip
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return fonts
