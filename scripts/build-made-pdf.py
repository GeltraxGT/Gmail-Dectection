#!/usr/bin/env python3
"""Build made.pdf from docs/MADE.md using ReportLab."""
from pathlib import Path
import re
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, PageTemplate, Frame, Paragraph, Spacer, PageBreak,
    Table, TableStyle, Preformatted, KeepTogether
)

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs" / "MADE.md"
OUTPUT = ROOT / "made.pdf"

NAVY = colors.HexColor("#0B1F3A")
INK = colors.HexColor("#172033")
MUTED = colors.HexColor("#617087")
CYAN = colors.HexColor("#E6F6F8")
LAVENDER = colors.HexColor("#E3DEFF")
CORAL = colors.HexColor("#F07B69")
LINE = colors.HexColor("#D7E1EA")

styles = getSampleStyleSheet()
styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=29, leading=34, textColor=NAVY, alignment=TA_CENTER, spaceAfter=12))
styles.add(ParagraphStyle(name="CoverSub", parent=styles["Normal"], fontName="Helvetica", fontSize=12, leading=18, textColor=MUTED, alignment=TA_CENTER, spaceAfter=8))
styles.add(ParagraphStyle(name="H1Custom", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=20, leading=25, textColor=NAVY, spaceBefore=16, spaceAfter=9, keepWithNext=True))
styles.add(ParagraphStyle(name="H2Custom", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=colors.HexColor("#24456B"), spaceBefore=12, spaceAfter=6, keepWithNext=True))
styles.add(ParagraphStyle(name="BodyCustom", parent=styles["BodyText"], fontName="Helvetica", fontSize=9.4, leading=14, textColor=INK, spaceAfter=6))
styles.add(ParagraphStyle(name="BulletCustom", parent=styles["BodyText"], fontName="Helvetica", fontSize=9.2, leading=13.5, textColor=INK, leftIndent=13, firstLineIndent=-8, bulletIndent=2, spaceAfter=3))
styles.add(ParagraphStyle(name="SmallCustom", parent=styles["BodyText"], fontName="Helvetica", fontSize=8, leading=11, textColor=MUTED))
styles.add(ParagraphStyle(name="CodeCustom", parent=styles["Code"], fontName="Courier", fontSize=7.5, leading=10, textColor=INK, backColor=colors.HexColor("#F2F6F9"), borderColor=LINE, borderWidth=.5, borderPadding=7, spaceBefore=4, spaceAfter=8))


def inline(text):
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"`(.+?)`", r"<font name='Courier'>\1</font>", text)
    return text


def footer(canvas, doc):
    canvas.saveState()
    width, height = A4
    canvas.setStrokeColor(LINE)
    canvas.line(18 * mm, 14 * mm, width - 18 * mm, 14 * mm)
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 9 * mm, "MailGuard AI · Implementation Guide")
    canvas.drawRightString(width - 18 * mm, 9 * mm, f"Page {doc.page}")
    canvas.restoreState()


class Document(BaseDocTemplate):
    def __init__(self, filename):
        super().__init__(filename, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm, topMargin=17*mm, bottomMargin=20*mm, title="MailGuard AI — Implementation Guide", author="MailGuard AI")
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="normal")
        self.addPageTemplates([PageTemplate(id="main", frames=frame, onPage=footer)])


def build():
    lines = SOURCE.read_text(encoding="utf-8").splitlines()
    story = []
    i = 0
    first_title = True
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.strip() == "---":
            i += 1
            continue
        if line.startswith("# "):
            title = line[2:].strip()
            if first_title:
                story.extend([Spacer(1, 24*mm), Paragraph(title, styles["CoverTitle"]), Paragraph("Architecture · Usage · Detection · Privacy · Roadmap", styles["CoverSub"]), Spacer(1, 5*mm), Paragraph("A technical guide to the current MailGuard AI Gmail Chrome Extension", styles["CoverSub"]), Spacer(1, 25*mm)])
                story.append(Table([[Paragraph("CURRENT IMPLEMENTATION", styles["SmallCustom"]), Paragraph("Manifest V3 · Gmail · local-first detection", styles["SmallCustom"])]], colWidths=[55*mm, 105*mm], style=TableStyle([("BACKGROUND", (0,0), (-1,-1), CYAN), ("BOX", (0,0), (-1,-1), .6, LINE), ("INNERGRID", (0,0), (-1,-1), .4, LINE), ("LEFTPADDING", (0,0), (-1,-1), 9), ("RIGHTPADDING", (0,0), (-1,-1), 9), ("TOPPADDING", (0,0), (-1,-1), 8), ("BOTTOMPADDING", (0,0), (-1,-1), 8)])))
                story.append(PageBreak())
                first_title = False
            else:
                story.append(Paragraph(inline(title), styles["H1Custom"]))
            i += 1
            continue
        if line.startswith("## "):
            story.append(Paragraph(inline(line[3:].strip()), styles["H1Custom"]))
            i += 1
            continue
        if line.startswith("### "):
            story.append(Paragraph(inline(line[4:].strip()), styles["H2Custom"]))
            i += 1
            continue
        if line.startswith("```"):
            code = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                code.append(lines[i])
                i += 1
            story.append(Preformatted("\n".join(code), styles["CodeCustom"]))
            i += 1
            continue
        if line.startswith("- "):
            items = []
            while i < len(lines) and lines[i].startswith("- "):
                items.append(lines[i][2:].strip())
                i += 1
            for item in items:
                story.append(Paragraph("• " + inline(item), styles["BulletCustom"]))
            continue
        if re.match(r"^\d+\. ", line):
            items = []
            while i < len(lines) and re.match(r"^\d+\. ", lines[i]):
                items.append(re.sub(r"^\d+\. ", "", lines[i]).strip())
                i += 1
            for n, item in enumerate(items, 1):
                story.append(Paragraph(f"<b>{n}.</b> {inline(item)}", styles["BulletCustom"]))
            continue
        if line.startswith("| "):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                raw = [x.strip() for x in lines[i].strip().strip("|").split("|")]
                if not all(set(x) <= set("-:") for x in raw):
                    rows.append([Paragraph(inline(x), styles["BodyCustom"]) for x in raw])
                i += 1
            if rows:
                table = Table(rows, repeatRows=1, colWidths=[55*mm, 105*mm])
                table.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,0), NAVY), ("TEXTCOLOR", (0,0), (-1,0), colors.white), ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"), ("GRID", (0,0), (-1,-1), .4, LINE), ("VALIGN", (0,0), (-1,-1), "TOP"), ("LEFTPADDING", (0,0), (-1,-1), 6), ("RIGHTPADDING", (0,0), (-1,-1), 6), ("TOPPADDING", (0,0), (-1,-1), 5), ("BOTTOMPADDING", (0,0), (-1,-1), 5)]))
                story.append(table)
                story.append(Spacer(1, 5))
            continue
        paragraph = line.strip()
        buffer = [paragraph]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith(("#", "- ", "```", "| ")) and not re.match(r"^\d+\. ", lines[i]):
            buffer.append(lines[i].strip())
            i += 1
        story.append(Paragraph(inline(" ".join(buffer)), styles["BodyCustom"]))
    Document(str(OUTPUT)).build(story)
    print(f"created {OUTPUT} ({OUTPUT.stat().st_size} bytes)")


if __name__ == "__main__":
    build()
