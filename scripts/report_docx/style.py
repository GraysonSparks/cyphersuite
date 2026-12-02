import sys

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor

d = Document(sys.argv[1])


def st(name, size=None, bold=None, color=None, before=None, after=None):
    try:
        s = d.styles[name]
    except KeyError:
        return
    f = s.font
    f.name = "Calibri"
    rpr = s.element.get_or_add_rPr()
    fonts = rpr.find("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}rFonts")
    if fonts is not None:
        for a in list(fonts.attrib):
            if "Theme" in a:
                del fonts.attrib[a]
    if size:
        f.size = Pt(size)
    if bold is not None:
        f.bold = bold
    if color:
        f.color.rgb = RGBColor.from_string(color)
    pf = s.paragraph_format
    if before is not None:
        pf.space_before = Pt(before)
    if after is not None:
        pf.space_after = Pt(after)


st("Normal", 11, after=6)
for n in ("Body Text", "First Paragraph", "Compact"):
    st(n, 11, before=0, after=6)
st("Title", 22, True, "1F3864", 0, 4)
st("Subtitle", 11, False, "404040", 0, 2)
st("Heading 1", 15, True, "1F3864", 18, 6)
st("Heading 2", 12.5, True, "2E5395", 12, 4)
st("Heading 3", 12, False, "1F4D78", 10, 4)
st("Source Code", 9.5)
for s in d.styles:
    if s.type == 1 and s.name.startswith("Heading"):
        s.font.italic = False
for sec in d.sections:
    sec.page_width, sec.page_height = Inches(8.5), Inches(11)
    sec.left_margin = sec.right_margin = Inches(1)
    sec.top_margin = sec.bottom_margin = Inches(1)

# Subtitle lines (byline and date) right after the title
paras = d.paragraphs
for i, p in enumerate(paras):
    if p.style.name == "Title":
        for q in paras[i + 1 : i + 3]:
            q.style = d.styles["Subtitle"]
        break
# Figure captions: italic paragraphs that start with "Figure"
for p in d.paragraphs:
    if p.text.startswith("Figure ") and p.runs and all(r.italic for r in p.runs if r.text.strip()):
        for r in p.runs:
            r.font.size = Pt(9.5)
            r.font.color.rgb = RGBColor(0x40, 0x40, 0x40)
        p.paragraph_format.space_after = Pt(12)
    if p.style.name.startswith("Heading") or p.style.name == "Title":
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
for shape in d.inline_shapes:
    if shape.width > Inches(6.5):
        ratio = Inches(6.5) / shape.width
        shape.width = Inches(6.5)
        shape.height = int(shape.height * ratio)
d.save(sys.argv[1])
