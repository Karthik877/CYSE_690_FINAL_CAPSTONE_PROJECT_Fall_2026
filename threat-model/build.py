"""Builds the threat model deliverable from threat-model.md.

Draws data-flow-diagram.png, then converts threat-model.md into a Word document
named per the syllabus. threat-model.md is the source; edit it, not the .docx.

Usage:
    python threat-model/build.py                    # writes "G - Group 5 - Threat Model - Draft.docx"
    python threat-model/build.py --date "17 Nov 2026"   # the submission name, with the submission date

Needs matplotlib and python-docx.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle
from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "threat-model.md"
DIAGRAM = HERE / "data-flow-diagram.png"

MASON_GREEN = "005239"
INK = "1F1F1F"
MUTED = "5F6368"
HEADER_FILL = MASON_GREEN
STRIPE_FILL = "F2F5F3"


# ---------------------------------------------------------------- diagram

def draw_diagram(path: Path) -> None:
    """The data flow diagram: zones are trust boundaries, boxes are elements, arrows are data flows."""
    fig, ax = plt.subplots(figsize=(13, 8.2), dpi=200)
    ax.set_xlim(0, 16)
    ax.set_ylim(0, 10)
    ax.axis("off")
    green, gold, grey = f"#{MASON_GREEN}", "#C99A06", "#5F6368"

    def zone(x, y, w, h, label):
        ax.add_patch(Rectangle((x, y), w, h, fill=False, ls=(0, (5, 4)), lw=1.4, ec="#B23A3A"))
        ax.text(x + 0.12, y + h - 0.1, label, ha="left", va="top", fontsize=9.5, color="#B23A3A", style="italic")

    def entity(x, y, w, h, text):
        ax.add_patch(Rectangle((x, y), w, h, fc="#FFFFFF", ec=grey, lw=1.6))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=10, color="#1F1F1F")

    def process(x, y, w, h, text):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.35",
                                    fc="#E6F0EB", ec=green, lw=1.8))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=10, color="#1F1F1F")

    def store(x, y, w, h, text):
        ax.add_patch(Rectangle((x, y), w, h, fc="#FFF7DC", ec="none"))
        ax.plot([x, x + w], [y + h, y + h], color=gold, lw=1.8)
        ax.plot([x, x + w], [y, y], color=gold, lw=1.8)
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=9.5, color="#1F1F1F")

    def flow(a, b, label, lx, ly, rad=0.0, both=False):
        ax.add_patch(FancyArrowPatch(a, b, arrowstyle="<|-|>" if both else "-|>", mutation_scale=13,
                                     lw=1.3, color="#333333", connectionstyle=f"arc3,rad={rad}"))
        if label:
            ax.text(lx, ly, label, ha="center", va="center", fontsize=8.3, color="#333333",
                    bbox=dict(boxstyle="round,pad=0.18", fc="white", ec="none", alpha=0.95))

    # Trust boundaries
    zone(0.25, 3.9, 4.0, 5.8, "Employee network")
    zone(4.75, 6.3, 3.3, 2.2, "TB1: sensor host (mirror port)")
    zone(4.75, 0.35, 6.4, 5.4, "Dashboard server (on-premises)")
    zone(11.65, 0.35, 4.1, 5.4, "SOC and admin workstations")
    zone(11.65, 6.3, 4.1, 3.4, "Internet")

    # Elements
    entity(0.6, 7.1, 3.3, 1.6, "E1  Employee machine\nbrowsers, scripts, agents")
    process(0.6, 5.3, 3.3, 1.1, "P4  Opt-in browser\nextension")
    store(0.6, 4.2, 3.3, 0.75, "D3  Unsent prompts queue")
    process(5.1, 6.6, 2.6, 1.3, "P1  Sensor\nparse, reassemble,\nfingerprint")
    process(5.1, 3.2, 2.6, 1.5, "P2  Ingest and\nscoring,\nprompt scan")
    process(8.25, 3.2, 2.6, 1.5, "P3  Web interface\nand API,\ntriage client")
    store(5.6, 0.7, 4.8, 1.05, "D1  SQLite: events, flows, prompts,\nsettings, encrypted API keys")
    entity(12.0, 7.75, 3.4, 1.1, "E2  LLM providers")
    entity(12.0, 6.6, 3.4, 0.9, "E5  Triage LLM (optional)")
    entity(12.0, 3.85, 3.4, 1.05, "E3  SOC analyst\n(viewer login)")
    entity(12.0, 1.95, 3.4, 1.05, "E4  Admin\n(admin token, CLI)")
    store(12.0, 0.65, 3.4, 0.8, "D2  Baseline and policy files")

    # Data flows
    flow((3.9, 8.55), (12.0, 8.55), "F1  LLM traffic (encrypted), crosses TB5", 8.0, 9.05)
    flow((3.9, 7.5), (5.1, 7.25), "mirrored\ncopy", 4.5, 7.75)
    flow((6.4, 6.6), (6.4, 4.7), "F2  events, flows\nHTTPS + ingest token (TB2)", 6.4, 6.02)
    flow((3.9, 5.75), (5.1, 4.25), "F3  prompts\nHTTPS + prompt\ntoken (TB3)", 4.25, 3.35)
    flow((2.25, 5.3), (2.25, 4.95), "", 0, 0)
    flow((7.7, 3.95), (8.25, 3.95), "", 0, 0, both=True)
    flow((6.4, 3.2), (6.9, 1.75), "", 0, 0, both=True)
    flow((9.55, 3.2), (9.1, 1.75), "", 0, 0, both=True)
    flow((10.85, 4.3), (12.0, 4.35), "F4  alerts, prompts\nlogin session (TB4)", 11.4, 5.15, both=True)
    flow((12.0, 2.45), (10.85, 3.5), "F5  baselines, policy,\nsettings, API keys\nadmin token (TB4)", 10.8, 2.35)
    flow((10.4, 4.7), (12.0, 7.05), "F6  pseudonymized\nfindings, on click\n(TB5)", 10.55, 6.15)
    flow((13.7, 1.45), (13.7, 1.95), "", 0, 0)

    # Legend
    lx, ly = 0.35, 0.55
    ax.add_patch(Rectangle((lx, ly + 2.15), 0.45, 0.3, fc="white", ec=grey, lw=1.4))
    ax.text(lx + 0.6, ly + 2.3, "External entity", va="center", fontsize=9)
    ax.add_patch(FancyBboxPatch((lx, ly + 1.6), 0.45, 0.3, boxstyle="round,pad=0.02,rounding_size=0.1",
                                fc="#E6F0EB", ec=green, lw=1.4))
    ax.text(lx + 0.6, ly + 1.75, "Process", va="center", fontsize=9)
    ax.add_patch(Rectangle((lx, ly + 1.05), 0.45, 0.3, fc="#FFF7DC", ec="none"))
    ax.plot([lx, lx + 0.45], [ly + 1.35, ly + 1.35], color=gold, lw=1.4)
    ax.plot([lx, lx + 0.45], [ly + 1.05, ly + 1.05], color=gold, lw=1.4)
    ax.text(lx + 0.6, ly + 1.2, "Data store", va="center", fontsize=9)
    ax.plot([lx, lx + 0.45], [ly + 0.65, ly + 0.65], color="#B23A3A", ls=(0, (4, 3)), lw=1.4)
    ax.text(lx + 0.6, ly + 0.65, "Trust boundary", va="center", fontsize=9)
    ax.add_patch(FancyArrowPatch((lx, ly + 0.15), (lx + 0.45, ly + 0.15), arrowstyle="-|>", mutation_scale=11,
                                 lw=1.2, color="#333333"))
    ax.text(lx + 0.6, ly + 0.15, "Data flow", va="center", fontsize=9)

    fig.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(fig)


# ---------------------------------------------------------------- markdown to Word

INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`)")


def add_inline(paragraph, text: str, size: float | None = None, color: str | None = None, bold: bool = False) -> None:
    """Add text with **bold** and `code` spans."""
    for part in INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            run = paragraph.add_run(part[2:-2])
            run.bold = True
        elif part.startswith("`") and part.endswith("`"):
            run = paragraph.add_run(part[1:-1])
            run.font.name = "Consolas"
            run.font.size = Pt(size - 1 if size else 9.5)
        else:
            run = paragraph.add_run(part)
            run.bold = bold or None
        if size and not part.startswith("`"):
            run.font.size = Pt(size)
        if color:
            run.font.color.rgb = RGBColor.from_string(color)


def shade(cell, fill: str) -> None:
    props = cell._tc.get_or_add_tcPr()
    shading = OxmlElement("w:shd")
    shading.set(qn("w:val"), "clear")
    shading.set(qn("w:color"), "auto")
    shading.set(qn("w:fill"), fill)
    props.append(shading)


def row_flag(row, name: str) -> None:
    """Set a row property such as tblHeader (repeat on each page) or cantSplit (keep on one page)."""
    flag = OxmlElement(f"w:{name}")
    flag.set(qn("w:val"), "true")
    row._tr.get_or_add_trPr().append(flag)


# Relative column widths for each table, keyed by its header row; others split evenly.
COLUMN_WEIGHTS = {
    ("ID", "Element", "Threat", "Existing controls", "Risk", "Next step"): (0.45, 0.65, 2.0, 1.75, 0.75, 1.4),
    ("ID", "Evasion", "Measured effect", "Existing controls", "Risk", "Next step"): (0.45, 1.5, 1.35, 1.3, 0.75, 1.65),
    ("Priority", "Action", "Threats", "Effort"): (0.7, 3.9, 1.3, 1.1),
    ("ID", "From, to", "What", "Protection"): (0.45, 0.95, 2.5, 3.1),
    ("ID", "Element", "Type"): (0.5, 4.8, 1.7),
    ("Threat", "How it was checked"): (1.2, 5.8),
}
TEXT_WIDTH = 7.0  # inches between 0.75 inch margins on US Letter


def add_table(doc: Document, rows: list[list[str]]) -> None:
    header, body = rows[0], rows[1:]
    weights = COLUMN_WEIGHTS.get(tuple(header), [1] * len(header))
    widths = [Inches(TEXT_WIDTH * w / sum(weights)) for w in weights]
    small = len(header) >= 5
    table = doc.add_table(rows=1 + len(body), cols=len(header))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.style = "Table Grid"
    table.autofit = False
    for r, values in enumerate([header, *body]):
        row = table.rows[r]
        row_flag(row, "cantSplit")
        if r == 0:
            row_flag(row, "tblHeader")
        for c, value in enumerate(values):
            cell = row.cells[c]
            cell.width = widths[c]
            para = cell.paragraphs[0]
            para.paragraph_format.space_after = Pt(0)
            if r == 0:
                add_inline(para, value, size=8.5 if small else 9.5, color="FFFFFF", bold=True)
                shade(cell, HEADER_FILL)
            else:
                add_inline(para, value, size=8.5 if small else 9.5)
                if r % 2 == 0:
                    shade(cell, STRIPE_FILL)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def configure(doc: Document) -> None:
    section = doc.sections[0]
    section.orientation = WD_ORIENT.PORTRAIT
    section.page_width, section.page_height = Inches(8.5), Inches(11)
    for side in ("left_margin", "right_margin"):
        setattr(section, side, Inches(0.75))
    section.top_margin = section.bottom_margin = Inches(0.8)

    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(6)
    for name, size, before in (("Title", 22, 0), ("Heading 1", 15, 14), ("Heading 2", 12.5, 10)):
        style = styles[name]
        style.font.name = "Calibri"
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = RGBColor.from_string(MASON_GREEN)
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(6)
        style.paragraph_format.keep_with_next = True
        # The theme's heading font would otherwise override the name above.
        fonts = style.element.rPr.find(qn("w:rFonts"))
        if fonts is not None:
            for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
                fonts.attrib.pop(qn(attr), None)

    footer = section.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
    add_inline(footer, "Group 5 (Claude Cult) · Threat Model · Page ", size=9, color=MUTED)
    run = footer.add_run()
    for kind, text in (("begin", None), (None, "PAGE"), ("end", None)):
        if kind:
            fld = OxmlElement("w:fldChar")
            fld.set(qn("w:fldCharType"), kind)
            run._r.append(fld)
        else:
            instr = OxmlElement("w:instrText")
            instr.set(qn("xml:space"), "preserve")
            instr.text = text
            run._r.append(instr)
    run.font.size = Pt(9)
    run.font.color.rgb = RGBColor.from_string(MUTED)


def build_docx(source: Path, out: Path) -> None:
    doc = Document()
    configure(doc)
    lines = source.read_text(encoding="utf-8").splitlines()
    i = 0
    first_heading = True
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(set(c) <= {"-", ":"} for c in cells):
                    rows.append(cells)
                i += 1
            add_table(doc, rows)
            continue
        image = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", line)
        if image:
            doc.add_picture(str(HERE / image.group(2)), width=Inches(TEXT_WIDTH))
            doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            caption = doc.add_paragraph()
            add_inline(caption, f"Figure 1. {image.group(1)}.", size=9, color=MUTED)
            i += 1
            continue
        heading = re.match(r"(#+) (.*)", line)
        if heading:
            level = len(heading.group(1))
            if first_heading:
                doc.add_paragraph(heading.group(2), style="Title")
                first_heading = False
            else:
                doc.add_paragraph(heading.group(2), style="Heading 1" if level == 2 else "Heading 2")
            i += 1
            continue
        bullet = re.match(r"(\s*)(- |\d+\. )(.*)", line)
        if bullet:
            style = "List Number" if bullet.group(2)[0].isdigit() else "List Bullet"
            para = doc.add_paragraph(style=style)
            para.paragraph_format.space_after = Pt(3)
            add_inline(para, bullet.group(3))
            i += 1
            continue
        para = doc.add_paragraph()
        add_inline(para, line)
        i += 1
    doc.core_properties.title = "Threat Model: Unauthorized LLM Usage Detector"
    doc.core_properties.author = "Group 5 (Claude Cult)"
    doc.save(out)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the threat model diagram and Word document")
    parser.add_argument("--date", help='Submission date, "DD Mon YYYY"; without it the file is named "Draft"')
    args = parser.parse_args()
    draw_diagram(DIAGRAM)
    out = HERE / f"G - Group 5 - Threat Model - {args.date or 'Draft'}.docx"
    build_docx(SOURCE, out)
    print(f"Wrote {DIAGRAM.name} and {out.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
