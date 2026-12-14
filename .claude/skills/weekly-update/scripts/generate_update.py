"""Renders a weekly project update into markdown, docx, and pptx from a data.json file.

Usage:
    python generate_update.py --data updates/week-03/data.json --outdir updates/week-03
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor, Inches

from pptx import Presentation
from pptx.util import Inches as PptxInches, Pt as PptxPt
from pptx.dml.color import RGBColor as PptxRGBColor
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN

MASON_GREEN = "005239"
MASON_GOLD = "FFC733"
MASON_GREEN_RGB = RGBColor(0x00, 0x52, 0x39)
MASON_GOLD_RGB = RGBColor(0xFF, 0xC7, 0x33)
PPTX_GREEN = PptxRGBColor(0x00, 0x52, 0x39)
PPTX_GOLD = PptxRGBColor(0xFF, 0xC7, 0x33)
PPTX_WHITE = PptxRGBColor(0xFF, 0xFF, 0xFF)
PPTX_DARK = PptxRGBColor(0x22, 0x22, 0x22)
PPTX_MUTED = PptxRGBColor(0x55, 0x55, 0x55)

DEFAULT_AI_DISCLOSURE = (
    "This document was drafted with the assistance of Claude Code (Anthropic). "
    "Claude was used to format and structure the team's reported status, achievements, "
    "blockers, next steps, and questions into this update. All reported content reflects "
    "the team's actual work and was reviewed by the team before submission."
)


def load_data(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def header_lines(data: dict) -> list[str]:
    professors = ", ".join(data.get("professors", ["Professor Wheeler", "Professor Horine"]))
    return [
        f"Team: {data.get('team_name', 'Claude Cult')}",
        f"Date: {data['date']}",
        f"Professors: {professors}",
    ]


# ---------- Markdown ----------

def render_markdown(data: dict) -> str:
    week = data["week_number"]
    lines = [f"# Weekly Project Update, Week {week}", ""]
    lines += [f"{line}  " for line in header_lines(data)]
    lines.append("")

    lines.append("## Project Status")
    lines.append(f"**{data['status']}**: {data['status_notes']}")
    lines.append("")

    recap = data.get("previous_recap") or []
    if recap:
        lines.append("## Recap of Last Week's Plan")
        for item in recap:
            lines.append(f"- ({item['outcome']}) {item['item']}" + (f", {item['note']}" if item.get("note") else ""))
        lines.append("")

    for title, key in [("Achievements", "achievements"), ("Blockers", "blockers"),
                        ("Next Steps", "next_steps"), ("Questions for the Professors", "questions")]:
        lines.append(f"## {title}")
        entries = data.get(key) or []
        if entries:
            for entry in entries:
                lines.append(f"- {entry}")
        else:
            lines.append("- None")
        lines.append("")

    lines.append("## AI Disclosure")
    lines.append(data.get("ai_disclosure", DEFAULT_AI_DISCLOSURE))
    lines.append("")

    return "\n".join(lines)


# ---------- DOCX ----------

def add_page_number_field(paragraph) -> None:
    run = paragraph.add_run()
    run.font.size = Pt(9)

    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = "PAGE"
    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    for el in (fld_begin, instr, fld_sep, fld_end):
        run._r.append(el)

    run2 = paragraph.add_run(" of ")
    run2.font.size = Pt(9)

    run3 = paragraph.add_run()
    run3.font.size = Pt(9)
    fld_begin2 = OxmlElement("w:fldChar")
    fld_begin2.set(qn("w:fldCharType"), "begin")
    instr2 = OxmlElement("w:instrText")
    instr2.set(qn("xml:space"), "preserve")
    instr2.text = "NUMPAGES"
    fld_sep2 = OxmlElement("w:fldChar")
    fld_sep2.set(qn("w:fldCharType"), "separate")
    fld_end2 = OxmlElement("w:fldChar")
    fld_end2.set(qn("w:fldCharType"), "end")
    for el in (fld_begin2, instr2, fld_sep2, fld_end2):
        run3._r.append(el)


def render_docx(data: dict, out_path: Path) -> None:
    doc = Document()

    section = doc.sections[0]
    footer_para = section.footer.paragraphs[0]
    footer_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    footer_para.add_run("Page ").font.size = Pt(9)
    add_page_number_field(footer_para)

    title = doc.add_heading(f"Weekly Project Update, Week {data['week_number']}", level=0)
    title.runs[0].font.color.rgb = MASON_GREEN_RGB

    for line in header_lines(data):
        p = doc.add_paragraph(line)
        p.runs[0].font.size = Pt(11)

    rule = doc.add_paragraph()
    rule_run = rule.add_run("_" * 60)
    rule_run.font.color.rgb = MASON_GOLD_RGB

    def add_section(heading: str, body_fn) -> None:
        h = doc.add_heading(heading, level=1)
        h.runs[0].font.color.rgb = MASON_GREEN_RGB
        body_fn()

    def status_body() -> None:
        p = doc.add_paragraph()
        p.add_run(f"{data['status']}: ").bold = True
        p.add_run(data["status_notes"])

    add_section("Project Status", status_body)

    recap = data.get("previous_recap") or []
    if recap:
        def recap_body() -> None:
            for item in recap:
                p = doc.add_paragraph(style="List Bullet")
                p.add_run(f"({item['outcome']}) ").bold = True
                p.add_run(item["item"])
                if item.get("note"):
                    p.add_run(f", {item['note']}")

        add_section("Recap of Last Week's Plan", recap_body)

    def list_section(entries: list[str]):
        def body() -> None:
            if entries:
                for entry in entries:
                    doc.add_paragraph(entry, style="List Bullet")
            else:
                doc.add_paragraph("None", style="List Bullet")
        return body

    add_section("Achievements", list_section(data.get("achievements") or []))
    add_section("Blockers", list_section(data.get("blockers") or []))
    add_section("Next Steps", list_section(data.get("next_steps") or []))
    add_section("Questions for the Professors", list_section(data.get("questions") or []))

    def disclosure_body() -> None:
        p = doc.add_paragraph()
        run = p.add_run(data.get("ai_disclosure", DEFAULT_AI_DISCLOSURE))
        run.italic = True
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0x55, 0x55, 0x55)

    add_section("AI Disclosure", disclosure_body)

    doc.save(str(out_path))


# ---------- PPTX ----------

def _set_background(slide, rgb: PptxRGBColor) -> None:
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = rgb


def _add_gold_bar(slide, prs) -> None:
    from pptx.enum.shapes import MSO_SHAPE
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, PptxInches(1.15), prs.slide_width, PptxInches(0.06))
    bar.fill.solid()
    bar.fill.fore_color.rgb = PPTX_GOLD
    bar.line.fill.background()
    bar.shadow.inherit = False


def _add_title_bar(slide, prs, text: str) -> None:
    from pptx.enum.shapes import MSO_SHAPE
    band = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, PptxInches(1.15))
    band.fill.solid()
    band.fill.fore_color.rgb = PPTX_GREEN
    band.line.fill.background()
    band.shadow.inherit = False

    box = slide.shapes.add_textbox(PptxInches(0.5), PptxInches(0.25), prs.slide_width - PptxInches(1), PptxInches(0.8))
    tf = box.text_frame
    tf.text = text
    run = tf.paragraphs[0].runs[0]
    run.font.size = PptxPt(30)
    run.font.bold = True
    run.font.color.rgb = PPTX_WHITE

    _add_gold_bar(slide, prs)


def _add_footer(slide, prs, data: dict, page_num: int, total_pages: int) -> None:
    professors = ", ".join(data.get("professors", ["Professor Wheeler", "Professor Horine"]))
    footer_text = f"{data.get('team_name', 'Claude Cult')}  |  {data['date']}  |  {professors}"
    footer_color = PPTX_DARK

    box = slide.shapes.add_textbox(PptxInches(0.5), prs.slide_height - PptxInches(0.45), prs.slide_width - PptxInches(1.7), PptxInches(0.35))
    tf = box.text_frame
    tf.text = footer_text
    run = tf.paragraphs[0].runs[0]
    run.font.size = PptxPt(10)
    run.font.color.rgb = footer_color

    page_box = slide.shapes.add_textbox(prs.slide_width - PptxInches(1.2), prs.slide_height - PptxInches(0.45), PptxInches(0.9), PptxInches(0.35))
    ptf = page_box.text_frame
    ptf.text = f"Page {page_num} of {total_pages}"
    ptf.paragraphs[0].alignment = PP_ALIGN.RIGHT
    prun = ptf.paragraphs[0].runs[0]
    prun.font.size = PptxPt(10)
    prun.font.color.rgb = footer_color


def _fit_font_size(entries: list[str], width_in: float, height_in: float,
                   largest: int = 18, smallest: int = 11) -> int:
    """Largest font size at which the entries roughly fit the box.

    python-pptx can't measure rendered text, and PowerPoint only applies
    shrink-to-fit after someone edits the text, so this estimates wrapped line
    counts from an average character width instead.
    """
    for size in range(largest, smallest - 1, -1):
        chars_per_line = max(1, int(width_in * 72 / (size * 0.52)))
        lines = sum(-(-max(len(e), 1) // chars_per_line) for e in entries)
        height = lines * size * 1.2 / 72 + len(entries) * size * 0.45 / 72
        if height <= height_in:
            return size
    return smallest


def _add_text(slide, left, top, width, height, text: str, size: int, color, bold=False, italic=False):
    box = slide.shapes.add_textbox(left, top, width, height)
    tf = box.text_frame
    tf.word_wrap = True
    tf.text = text
    run = tf.paragraphs[0].runs[0]
    run.font.size = PptxPt(size)
    run.font.bold = bold
    run.font.italic = italic
    run.font.color.rgb = color
    return tf


def _column_font_size(entries: list[str], width_in: float, height_in: float,
                      prefixes: list[str] | None = None) -> int:
    """Font size that fits a column's bullets below its heading."""
    entries = entries or ["None"]
    prefixes = prefixes or [""] * len(entries)
    return _fit_font_size([p + e for p, e in zip(prefixes, entries)], width_in - 0.3, height_in - 0.7)


def _add_column(slide, left_in: float, top_in: float, width_in: float, height_in: float,
                heading: str, entries: list[str], prefixes: list[str] | None = None,
                size: int | None = None) -> None:
    """A green column heading with a short gold underline, then bullets sized to fit.

    Pass size to give side-by-side columns the same font size.
    """
    from pptx.enum.shapes import MSO_SHAPE

    _add_text(slide, PptxInches(left_in), PptxInches(top_in), PptxInches(width_in), PptxInches(0.5),
              heading, 20, PPTX_GREEN, bold=True)
    rule = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, PptxInches(left_in + 0.1), PptxInches(top_in + 0.52),
                                  PptxInches(1.2), PptxInches(0.05))
    rule.fill.solid()
    rule.fill.fore_color.rgb = PPTX_GOLD
    rule.line.fill.background()
    rule.shadow.inherit = False

    entries = entries or ["None"]
    prefixes = prefixes or [""] * len(entries)
    body_top = top_in + 0.7
    body_height = height_in - 0.7
    size = size or _column_font_size(entries, width_in, height_in, prefixes)

    box = slide.shapes.add_textbox(PptxInches(left_in), PptxInches(body_top), PptxInches(width_in), PptxInches(body_height))
    tf = box.text_frame
    tf.word_wrap = True
    for i, (prefix, entry) in enumerate(zip(prefixes, entries)):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = PptxPt(size * 0.45)
        bullet = p.add_run()
        bullet.text = "• "
        bullet.font.color.rgb = PPTX_GOLD
        bullet.font.size = PptxPt(size)
        bullet.font.bold = True
        if prefix:
            lead = p.add_run()
            lead.text = prefix
            lead.font.size = PptxPt(size)
            lead.font.bold = True
            lead.font.color.rgb = PPTX_GREEN
        body = p.add_run()
        body.text = entry
        body.font.size = PptxPt(size)
        body.font.color.rgb = PPTX_DARK


def render_pptx(data: dict, out_path: Path) -> None:
    """Render a short deck: overview, this week, next week.

    1. Overview: title, team/date/professors, status, and last week's recap.
    2. This Week: achievements and blockers side by side.
    3. Next Week: next steps and questions side by side, plus the AI disclosure.
    """
    from pptx.enum.shapes import MSO_SHAPE

    prs = Presentation()
    prs.slide_width = PptxInches(13.333)
    prs.slide_height = PptxInches(7.5)
    blank = prs.slide_layouts[6]
    total = 3

    # --- Slide 1: overview ---
    # Same header as the other slides; team, date, and professors go on a line
    # just below it (they're also in every slide's footer).
    slide = prs.slides.add_slide(blank)
    _set_background(slide, PPTX_WHITE)
    _add_title_bar(slide, prs, f"Weekly Project Update, Week {data['week_number']}")
    _add_text(slide, PptxInches(0.6), PptxInches(1.35), PptxInches(12.1), PptxInches(0.45),
              "  |  ".join(line.split(": ", 1)[1] for line in header_lines(data)), 16, PPTX_MUTED)

    # The status badge is centered vertically on the status notes beside it.
    recap = data.get("previous_recap") or []
    notes_top = 2.0
    # Same height with or without a recap, so the status always sits just under the header.
    notes_height = 1.6
    notes_size = _fit_font_size([data["status_notes"]], 9.6, notes_height, largest=20, smallest=12)
    notes = _add_text(slide, PptxInches(3.2), PptxInches(notes_top), PptxInches(9.6), PptxInches(notes_height),
                      data["status_notes"], notes_size, PPTX_DARK)
    notes.vertical_anchor = MSO_ANCHOR.MIDDLE

    badge_height = 0.6
    pill = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, PptxInches(0.6),
                                  PptxInches(notes_top + (notes_height - badge_height) / 2),
                                  PptxInches(2.3), PptxInches(badge_height))
    pill.fill.solid()
    pill.fill.fore_color.rgb = PPTX_GOLD
    pill.line.fill.background()
    pill.shadow.inherit = False
    ptf = pill.text_frame
    ptf.vertical_anchor = MSO_ANCHOR.MIDDLE
    ptf.text = data["status"]
    ptf.paragraphs[0].alignment = PP_ALIGN.CENTER
    ptf.paragraphs[0].runs[0].font.size = PptxPt(20)
    ptf.paragraphs[0].runs[0].font.bold = True
    ptf.paragraphs[0].runs[0].font.color.rgb = PPTX_GREEN

    if recap:
        _add_column(
            slide, 0.6, 3.85, 12.1, 3.05,
            "Recap of Last Week's Plan",
            [item["item"] + (f": {item['note']}" if item.get("note") else "") for item in recap],
            prefixes=[f"{item['outcome']}: " for item in recap],
        )
    _add_footer(slide, prs, data, 1, total)

    # --- Slide 2: this week ---
    slide = prs.slides.add_slide(blank)
    _set_background(slide, PPTX_WHITE)
    _add_title_bar(slide, prs, "This Week")
    achievements, blockers = data.get("achievements") or [], data.get("blockers") or []
    size = min(_column_font_size(achievements, 7.2, 5.4), _column_font_size(blockers, 4.6, 5.4))
    _add_column(slide, 0.6, 1.5, 7.2, 5.4, "Achievements", achievements, size=size)
    _add_column(slide, 8.2, 1.5, 4.6, 5.4, "Blockers", blockers, size=size)
    _add_footer(slide, prs, data, 2, total)

    # --- Slide 3: next week ---
    slide = prs.slides.add_slide(blank)
    _set_background(slide, PPTX_WHITE)
    _add_title_bar(slide, prs, "Next Week")
    next_steps, questions = data.get("next_steps") or [], data.get("questions") or []
    size = min(_column_font_size(next_steps, 6.6, 4.3), _column_font_size(questions, 5.2, 4.3))
    _add_column(slide, 0.6, 1.5, 6.6, 4.3, "Next Steps", next_steps, size=size)
    _add_column(slide, 7.6, 1.5, 5.2, 4.3, "Questions for the Professors", questions, size=size)
    disclosure = data.get("ai_disclosure", DEFAULT_AI_DISCLOSURE)
    _add_text(slide, PptxInches(0.6), PptxInches(5.95), PptxInches(12.1), PptxInches(0.4),
              "AI Disclosure", 12, PPTX_GREEN, bold=True)
    _add_text(slide, PptxInches(0.6), PptxInches(6.25), PptxInches(12.1), PptxInches(0.75),
              disclosure, 10, PptxRGBColor(0x55, 0x55, 0x55), italic=True)
    _add_footer(slide, prs, data, 3, total)

    prs.save(str(out_path))


# ---------- Main ----------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate weekly update docx/pptx/md from data.json")
    parser.add_argument("--data", required=True, help="Path to the week's data.json")
    parser.add_argument("--outdir", required=True, help="Directory to write output files into")
    args = parser.parse_args(argv)

    data = load_data(args.data)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    week = data["week_number"]
    date_str = data["date"]

    md_path = outdir / f"weekly-update-week-{week:02d}.md"
    md_path.write_text(render_markdown(data), encoding="utf-8")

    docx_path = outdir / f"G - Group 5 - Weekly Update Week {week} - {date_str}.docx"
    render_docx(data, docx_path)

    pptx_path = outdir / f"G - Group 5 - Weekly Update Week {week} - {date_str}.pptx"
    render_pptx(data, pptx_path)

    print(f"Wrote {md_path}")
    print(f"Wrote {docx_path}")
    print(f"Wrote {pptx_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
