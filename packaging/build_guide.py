"""Build the user guide PDF from docs/KULLANIM_KILAVUZU.md.

    python packaging/build_guide.py [output.pdf]

Understands the Markdown subset the guide uses: headings (#, ##), paragraphs,
bullet and numbered lists, tables, fenced code blocks, block quotes, horizontal
rules and inline **bold**, *italic* and `code`. Uses the fonts bundled with
Asgard so Turkish characters render on every platform.
"""

from __future__ import annotations

import html
import re
import sys
import textwrap
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    HRFlowable,
    Image,
    KeepTogether,
    ListFlowable,
    ListItem,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from asgard import __version__
from asgard.resources import font_path, resource_path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs" / "KULLANIM_KILAVUZU.md"
DEFAULT_OUTPUT = ROOT / "Asgard-Kullanim-Kilavuzu.pdf"
NAVY = colors.HexColor("#000060")
GREY = colors.HexColor("#4A5372")
LIGHT = colors.HexColor("#E8ECF6")
TITLE = "Asgard Kullanım Kılavuzu"  # noqa: RUF001 - Turkish dotless i


def _register_fonts() -> None:
    for name, kind in (("Inter", "regular"), ("Inter-Bold", "bold"),
                       ("Inter-SemiBold", "semibold"), ("Mono", "mono")):  # fmt: skip
        pdfmetrics.registerFont(TTFont(name, str(font_path(kind))))
    pdfmetrics.registerFontFamily(
        "Inter", normal="Inter", bold="Inter-Bold", italic="Inter", boldItalic="Inter-Bold"
    )


def _styles() -> dict[str, ParagraphStyle]:
    base = ParagraphStyle("body", fontName="Inter", fontSize=10, leading=14.5,
                          textColor=colors.HexColor("#0B1035"), alignment=TA_LEFT,
                          spaceAfter=5)  # fmt: skip
    return {
        "title": ParagraphStyle("title", parent=base, fontName="Inter-Bold", fontSize=26,
                                leading=31, textColor=NAVY, spaceAfter=6),
        "subtitle": ParagraphStyle("subtitle", parent=base, fontSize=12, textColor=GREY,
                                   spaceAfter=14),
        "h2": ParagraphStyle("h2", parent=base, fontName="Inter-Bold", fontSize=16,
                             leading=20, textColor=NAVY, spaceBefore=6, spaceAfter=8),
        "body": base,
        "cell": ParagraphStyle("cell", parent=base, fontSize=8.8, leading=11.5, spaceAfter=0),
        "head": ParagraphStyle("head", parent=base, fontName="Inter-Bold", fontSize=8.8,
                               leading=11.5, spaceAfter=0, textColor=NAVY),
        "quote": ParagraphStyle("quote", parent=base, leftIndent=10, textColor=GREY,
                                borderColor=NAVY, borderWidth=0, borderPadding=0),
        "code": ParagraphStyle("code", fontName="Mono", fontSize=7.8, leading=10.2,
                               textColor=colors.HexColor("#0B1035")),
    }  # fmt: skip


def inline(text: str) -> str:
    """Markdown inline markup to reportlab's mini-HTML."""
    out = html.escape(text, quote=False)
    out = re.sub(r"`([^`]+)`", r'<font name="Mono" size="8.6">\1</font>', out)
    out = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", out)
    out = re.sub(r"(?<![*\w])\*([^*]+)\*(?!\*)", r'<font color="#4A5372">\1</font>', out)
    return out


def _table(rows: list[list[str]], styles: dict[str, ParagraphStyle], width: float) -> Table:
    head, *body = rows
    data = [[Paragraph(inline(c), styles["head"]) for c in head]]
    data += [[Paragraph(inline(c), styles["cell"]) for c in row] for row in body]
    columns = len(head)
    weights = [max(len(r[i]) if i < len(r) else 0 for r in rows) for i in range(columns)]
    weights = [min(max(w, 8), 60) for w in weights]
    widths = [width * w / sum(weights) for w in weights]
    table = Table(data, colWidths=widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), LIGHT),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D3D9E8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))  # fmt: skip
    return table


def _split_row(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def parse(markdown: str, styles: dict[str, ParagraphStyle], width: float) -> list[object]:
    """Flowables for the guide."""
    story: list[object] = []
    lines = markdown.splitlines()
    i = 0
    paragraph: list[str] = []

    def flush() -> None:
        if paragraph:
            story.append(Paragraph(inline(" ".join(paragraph)), styles["body"]))
            paragraph.clear()

    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("```"):
            flush()
            block = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                block.append(lines[i])
                i += 1
            wrapped = []
            for raw in block:  # long lines would run off the page
                wrapped += textwrap.wrap(raw, 100, subsequent_indent="    ",
                                         drop_whitespace=False) or [""]  # fmt: skip
            code = Preformatted("\n".join(wrapped), styles["code"])
            frame = Table([[code]], colWidths=[width])
            frame.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F3F5FA")),
                ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#D3D9E8")),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))  # fmt: skip
            story += [frame, Spacer(1, 6)]
        elif stripped.startswith("# "):
            flush()
            story.append(Paragraph(inline(stripped[2:]), styles["title"]))
        elif stripped.startswith("## "):
            flush()
            if story and stripped[3:4].isdigit():
                story.append(PageBreak())
            story.append(Paragraph(inline(stripped[3:]), styles["h2"]))
        elif stripped == "---":
            flush()
            story.append(HRFlowable(width="100%", thickness=0.5, color=LIGHT,
                                    spaceBefore=4, spaceAfter=8))  # fmt: skip
        elif stripped.startswith("|"):
            flush()
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                if not re.fullmatch(r"\|[\s:|-]+\|", lines[i].strip()):
                    rows.append(_split_row(lines[i]))
                i += 1
            story += [_table(rows, styles, width), Spacer(1, 8)]
            continue
        elif stripped.startswith(">"):
            flush()
            quote = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip().lstrip(">").strip())
                i += 1
            box = Table([[Paragraph(inline(" ".join(quote)), styles["quote"])]],
                        colWidths=[width])  # fmt: skip
            box.setStyle(TableStyle([
                ("LINEBEFORE", (0, 0), (0, -1), 2.5, NAVY),
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F3F5FA")),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ]))  # fmt: skip
            story += [box, Spacer(1, 6)]
            continue
        elif re.match(r"^(\d+\.|-)\s", stripped):
            flush()
            ordered = stripped[0].isdigit()
            items = []
            while i < len(lines) and re.match(r"^(\d+\.|-)\s", lines[i].strip()):
                text = re.sub(r"^(\d+\.|-)\s+", "", lines[i].strip())
                i += 1
                while i < len(lines) and lines[i].startswith("  ") and lines[i].strip():
                    text += " " + lines[i].strip()
                    i += 1
                items.append(ListItem(Paragraph(inline(text), styles["body"]), leftIndent=14))
            story.append(ListFlowable(items, bulletType="1" if ordered else "bullet",
                                      start="1" if ordered else "•", leftIndent=14,
                                      bulletFontName="Inter", bulletFontSize=9))  # fmt: skip
            continue
        elif not stripped:
            flush()
        else:
            paragraph.append(stripped)
        i += 1
    flush()
    return story


def _footer(canvas: object, doc: object) -> None:
    canvas.saveState()  # type: ignore[attr-defined]
    canvas.setFont("Inter", 8)  # type: ignore[attr-defined]
    canvas.setFillColor(GREY)  # type: ignore[attr-defined]
    canvas.drawString(18 * mm, 10 * mm, f"{TITLE} · {__version__}")  # type: ignore[attr-defined]
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, str(doc.page))  # type: ignore[attr-defined]
    canvas.restoreState()  # type: ignore[attr-defined]


def build(output: Path = DEFAULT_OUTPUT, source: Path = SOURCE) -> Path:
    """Write the PDF and return its path."""
    _register_fonts()
    styles = _styles()
    doc = SimpleDocTemplate(str(output), pagesize=A4, leftMargin=18 * mm,
                            rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
                            title=TITLE, author="Asgard",
                            subject=f"Asgard {__version__}")  # fmt: skip
    logo = Image(str(resource_path("branding", "logo.png")), width=34 * mm, height=34 * mm)
    logo.hAlign = "LEFT"
    story: list[object] = [logo, Spacer(1, 6)]
    story += parse(source.read_text(encoding="utf-8"), styles, doc.width)
    story[2:4] = [KeepTogether(story[2:4])]
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)  # type: ignore[arg-type]
    return output


if __name__ == "__main__":
    target = build(Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUTPUT)
    print(target)
