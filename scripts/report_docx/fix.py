import math
import sys

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt

TOTAL = 9360
src = sys.argv[1]
d = Document(src)


def el(tag, **attrs):
    e = OxmlElement(tag)
    for k, v in attrs.items():
        e.set(qn(k), v)
    return e


for t in d.tables:
    tbl = t._tbl
    tblPr = tbl.tblPr
    for child in list(tblPr):
        if child.tag in (
            qn("w:tblW"),
            qn("w:tblLayout"),
            qn("w:tblCellMar"),
            qn("w:tblLook"),
            qn("w:tblStyle"),
        ):
            tblPr.remove(child)
    tblPr.append(el("w:tblW", **{"w:w": str(TOTAL), "w:type": "dxa"}))
    tblPr.append(el("w:tblLayout", **{"w:type": "fixed"}))
    mar = el("w:tblCellMar")
    for side, v in (("top", "60"), ("left", "100"), ("bottom", "60"), ("right", "100")):
        mar.append(el(f"w:{side}", **{"w:w": v, "w:type": "dxa"}))
    tblPr.append(mar)
    ncols = len(t.columns)
    lens = [0] * ncols
    for row in t.rows:
        for i, c in enumerate(row.cells[:ncols]):
            lens[i] = max(lens[i], len(c.text))
    weights = [max(math.sqrt(n), 3) for n in lens]
    widths = [int(TOTAL * w / sum(weights)) for w in weights]
    grid = tbl.tblGrid
    for gc, w in zip(grid.findall(qn("w:gridCol")), widths, strict=False):
        gc.set(qn("w:w"), str(w))
    for r, row in enumerate(t.rows):
        if r == 0:
            trPr = row._tr.get_or_add_trPr()
            trPr.append(el("w:tblHeader", **{"w:val": "true"}))
        for i, c in enumerate(row.cells[:ncols]):
            tcPr = c._tc.get_or_add_tcPr()
            for child in list(tcPr):
                if child.tag in (qn("w:tcW"), qn("w:tcBorders"), qn("w:shd")):
                    tcPr.remove(child)
            tcPr.append(el("w:tcW", **{"w:w": str(widths[i]), "w:type": "dxa"}))
            b = el("w:tcBorders")
            for side in ("top", "left", "bottom", "right"):
                b.append(
                    el(
                        f"w:{side}",
                        **{"w:val": "single", "w:sz": "4", "w:space": "0", "w:color": "BFBFBF"},
                    )
                )
            tcPr.append(b)
            if r == 0:
                tcPr.append(
                    el("w:shd", **{"w:val": "clear", "w:color": "auto", "w:fill": "E8EEF4"})
                )
            for p in c.paragraphs:
                p.paragraph_format.space_before = Pt(0)
                p.paragraph_format.space_after = Pt(0)
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
                for run in p.runs:
                    run.font.size = Pt(9.5)
                    if r == 0:
                        run.font.bold = True

for p in d.paragraphs:
    if p.style.name.startswith("Heading") or p.style.name in ("Title",):
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT

for shape in d.inline_shapes:
    if shape.width > Inches(6.5):
        ratio = Inches(6.5) / shape.width
        shape.width = Inches(6.5)
        shape.height = int(shape.height * ratio)

d.save(src)
print("fixed", len(d.tables), "tables")
