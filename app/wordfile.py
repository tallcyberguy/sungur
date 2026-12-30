"""Filling a Word template. The template is an ordinary .docx with {{ name }} where a value goes. It holds no code: a name is
looked up, never evaluated, and what is put in is not searched again, so "{{ 7*7 }}" in a command line stays text.

A name alone in its paragraph can stand for a block: paragraphs, lists, evidence boxes, tables and pictures. Blocks use the styles
"Sungur Bullet", "Sungur Code", "Sungur Caption", "Sungur Heading" and "Sungur Table". A template can define them to set the look;
those it does not have are added.
"""
import copy
import io
import re
import zipfile

from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.image.image import Image
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Pt, RGBColor

FIELD = re.compile(r"\{\{\s*([a-z0-9_]+)\s*\}\}")
MAX_FILE, MAX_UNPACKED, MAX_PARTS = 10 * 2**20, 60 * 2**20, 500
PICTURE_WIDTH, PICTURE_HEIGHT = Cm(15.5), Cm(19)
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")
DARK = "1F3864"
BREAKS = ("w:sectPr", "w:pageBreakBefore")  # belong to the one paragraph of the template that has them


def clean(v):
    """Text from evidence: control characters and hidden direction marks are made visible, as in the HTML report."""
    s = CONTROL.sub("\ufffd", str("" if v is None else v).replace("\r\n", "\n").replace("\r", "\n"))
    return HIDDEN.sub(lambda m: f"[U+{ord(m[0]):04X}]", s)


# ---------------- checking a template ----------------

def _unzip(data):
    if len(data) > MAX_FILE:
        raise ValueError("the file is larger than 10 MB")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = z.infolist()
        if len(infos) > MAX_PARTS or sum(i.file_size for i in infos) > MAX_UNPACKED:
            raise ValueError("the file is too large when unpacked")
        return {i.filename: z.read(i) for i in infos}
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, OSError):
        raise ValueError("not a Word file (.docx)")


def check(data, known):
    """The names a template uses. ValueError: it cannot be used, and why. known: {name: whether it is a block}."""
    parts = _unzip(data)
    if b"wordprocessingml.document.main+xml" not in parts.get("[Content_Types].xml", b""):
        raise ValueError("not a Word file (.docx); files with macros (.docm) and .dotx are not taken")
    for name, raw in parts.items():
        low = name.lower()
        if "vbaproject" in low or "/embeddings/" in low or "/activex/" in low:
            raise ValueError(f"the template has macros or embedded objects ({name})")
        if low.endswith((".xml", ".rels")):
            text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
            if "<!DOCTYPE" in text or "<!ENTITY" in text:
                raise ValueError(f"{name} has a document type definition")
            if low.endswith(".rels"):
                for rel in re.findall(r"<(?:\w+:)?Relationship\s[^>]*>", text):
                    kind = re.search(r"Type\s*=\s*[\"'][^\"']*/([^\"'/]+)[\"']", rel)
                    if re.search(r"TargetMode\s*=\s*[\"']External", rel) and (not kind or kind[1] != "hyperlink"):
                        raise ValueError(f"the template loads something from outside the file ({kind[1] if kind else name})")
                    if kind and kind[1] in ("aFChunk", "attachedTemplate", "oleObject", "vbaProject"):
                        raise ValueError(f"the template has a part that is not allowed ({kind[1]})")
            fields = "".join(re.findall(r"<w:instrText[^>]*>([^<]*)<", text)) + " ".join(re.findall(r"w:instr=\"([^\"]*)\"", text))
            if bad := re.search(r"(?i)\b(DDEAUTO|DDE|INCLUDETEXT|INCLUDEPICTURE|LINK|EMBED|IMPORT)\b", fields):
                raise ValueError(f"the template has a field that loads other files ({bad[1]})")
    try:
        doc = Document(io.BytesIO(data))
        found = set()
        for p in _paragraphs(doc):
            text = "".join(t.text or "" for t in _texts(p))
            for name in FIELD.findall(text):
                if name not in known:
                    raise ValueError(f"unknown name {{{{ {name} }}}}")
                if known[name] and text.strip() != FIELD.search(text)[0]:
                    raise ValueError(f"{{{{ {name} }}}} has to stand alone in its paragraph")
                found.add(name)
            if left := re.search(r"\{\{.{0,40}|\{%.{0,40}", FIELD.sub("", text)):
                raise ValueError(f"not a name Sungur knows: {left[0]}")
    except ValueError:
        raise
    except Exception as e:  # whatever a damaged file makes of the parser
        raise ValueError(f"the file cannot be read as Word: {type(e).__name__}")
    if not found:
        raise ValueError("no {{ name }} in it, so nothing would be filled in")
    return found


# ---------------- finding the places ----------------

def _paragraphs(doc):
    """Every paragraph of the text, headers and footers, text boxes and tables included."""
    roots = [doc.element.body] + [r.target_part.element for r in doc.part.rels.values()
                                  if not r.is_external and r.reltype.rsplit("/", 1)[-1] in ("header", "footer")]
    return [p for root in roots for p in root.iter(qn("w:p"))]


def _texts(p):
    """The text elements of this paragraph, not those of a text box inside it."""
    return [t for t in p.iter(qn("w:t")) if next(a for a in t.iterancestors() if a.tag == qn("w:p")) is p]


def _inline(p, values):
    """Word splits a line into runs as it likes. The value goes where the name starts and takes the look of that place."""
    ts = _texts(p)
    text = "".join(t.text or "" for t in ts)
    for m in reversed(list(FIELD.finditer(text))):
        at, put = 0, clean(values[m[1]]).replace("\n", " ")
        for t in ts:
            s = t.text or ""
            a, b = max(m.start() - at, 0), min(m.end() - at, len(s))
            if a < b:
                t.text, put = s[:a] + put + s[b:], ""
                t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
            at += len(s)


# ---------------- styles ----------------

def _styles(doc):
    """{role: (style id, whether a bullet sign has to be written)}; adds what the template lacks."""
    have = {s.name: s for s in doc.styles}
    out = {}
    for role, name, other in (("bullet", "Sungur Bullet", "List Bullet"), ("code", "Sungur Code", None), ("caption", "Sungur Caption", None),
                              ("heading", "Sungur Heading", None)):
        s = have.get(name) or have.get(other)
        made = s is None
        if made:
            s = doc.styles.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
            s.base_style = doc.styles.default(WD_STYLE_TYPE.PARAGRAPH)
            f, look = s.font, s.paragraph_format
            if role == "bullet":
                look.left_indent, look.first_line_indent, look.space_after = Cm(1), Cm(-0.5), Pt(4)
            elif role == "code":
                f.name, f.size = "Consolas", Pt(8)
                look.left_indent, look.space_after = Cm(0.4), Pt(7)
                s.element.get_or_add_pPr().insert_element_before(parse_xml(f'<w:shd {nsdecls("w")} w:val="clear" w:color="auto" w:fill="EEF1F6"/>'),
                                                                 "w:tabs", "w:spacing", "w:ind", "w:jc")
            elif role == "caption":
                f.italic, f.size, f.color.rgb = True, Pt(8), RGBColor(0x66, 0x66, 0x66)
                look.alignment, look.space_after = 1, Pt(10)
            else:
                f.bold, f.size, f.color.rgb = True, Pt(11), RGBColor.from_string(DARK)
                look.space_before, look.space_after, look.keep_with_next = Pt(10), Pt(4), True
        out[role] = (s.style_id, made and role == "bullet")
    if "Sungur Table" not in have:
        side = "".join(f'<w:{x} w:val="single" w:sz="4" w:space="0" w:color="A6A6A6"/>' for x in ("top", "left", "bottom", "right", "insideH", "insideV"))
        doc.styles.element.append(parse_xml(
            f'<w:style {nsdecls("w")} w:type="table" w:customStyle="1" w:styleId="SungurTable"><w:name w:val="Sungur Table"/>'
            f'<w:pPr><w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/></w:pPr><w:rPr><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr>'
            f'<w:tblPr><w:tblBorders>{side}</w:tblBorders><w:tblCellMar><w:top w:w="40" w:type="dxa"/><w:left w:w="80" w:type="dxa"/>'
            f'<w:bottom w:w="40" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr>'
            f'<w:tblStylePr w:type="firstRow"><w:rPr><w:b/><w:color w:val="FFFFFF"/></w:rPr><w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="{DARK}"/></w:tcPr></w:tblStylePr></w:style>'))
        out["table"] = ("SungurTable", False)
    else:
        out["table"] = (have["Sungur Table"].style_id, False)
    return out


# ---------------- blocks ----------------
# ("text", s) ("bold", s) ("bullet", s) ("code", s) ("heading", s) ("caption", s) ("table", head, rows, widths) ("picture", bytes)

def _run(text, look=None, bold=False):
    r = OxmlElement("w:r")
    if look is not None:
        r.append(copy.deepcopy(look))
    if bold:
        pr = r.find(qn("w:rPr"))
        if pr is None:
            pr = OxmlElement("w:rPr")
            r.append(pr)
        if pr.find(qn("w:b")) is None:
            first = 1 if len(pr) and pr[0].tag in (qn("w:rStyle"), qn("w:rFonts")) else 0
            pr.insert(first, OxmlElement("w:b"))
    for i, line in enumerate(clean(text).split("\n")):
        if i:
            r.append(OxmlElement("w:br"))
        t = OxmlElement("w:t")
        t.text = line
        t.set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
        r.append(t)
    return r


def _paragraph(text, style=None, model=None, bold=False):
    p = OxmlElement("w:p")
    look = None
    if style:
        pr = OxmlElement("w:pPr")
        name = OxmlElement("w:pStyle")
        name.set(qn("w:val"), style)
        pr.append(name)
        p.append(pr)
    elif model is not None:
        pr = model.find(qn("w:pPr"))
        if pr is not None:
            pr = copy.deepcopy(pr)
            for x in BREAKS:
                for el in pr.findall(qn(x)):
                    pr.remove(el)
            p.append(pr)
        first = model.find(qn("w:r"))
        look = first.find(qn("w:rPr")) if first is not None else None
    if text is not None:
        p.append(_run(text, look, bold))
    return p


def _table(head, rows, widths, style):
    def cell(text, share):
        c = OxmlElement("w:tc")
        c.append(parse_xml(f'<w:tcPr {nsdecls("w")}><w:tcW w:w="{int(share * 50)}" w:type="pct"/></w:tcPr>'))
        p = _paragraph(text)
        p.insert(0, parse_xml(f'<w:pPr {nsdecls("w")}><w:spacing w:before="0" w:after="0"/></w:pPr>'))
        c.append(p)
        return c
    total = sum(widths)
    shares = [w * 100 / total for w in widths]
    t = parse_xml(f'<w:tbl {nsdecls("w")}><w:tblPr><w:tblStyle w:val="{style}"/><w:tblW w:w="5000" w:type="pct"/><w:tblLayout w:type="fixed"/>'
                  '<w:tblLook w:val="0020" w:firstRow="1" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="1" w:noVBand="1"/></w:tblPr>'
                  "<w:tblGrid>" + "".join(f'<w:gridCol w:w="{int(s * 90)}"/>' for s in shares) + "</w:tblGrid></w:tbl>")
    for i, row in enumerate([head, *rows]):
        tr = parse_xml(f'<w:tr {nsdecls("w")}><w:trPr><w:cantSplit/>{"<w:tblHeader/>" if not i else ""}</w:trPr></w:tr>')
        for text, share in zip(row, shares):
            tr.append(cell(text, share))
        t.append(tr)
    return t


def picture_size(data):
    """(width, height) as printed. ValueError: not a picture Word can show."""
    try:
        im = Image.from_blob(data)
        w, h = int(im.width), int(im.height)
    except Exception:
        raise ValueError("not a PNG or JPEG picture")
    if not w or not h:
        raise ValueError("the picture has no size")
    k = min(1, PICTURE_WIDTH / w, PICTURE_HEIGHT / h)
    return max(1, int(w * k)), max(1, int(h * k))


def _picture(doc, data):
    w, h = picture_size(data)
    page = doc.sections[0]
    room = (page.page_width or 0) - (page.left_margin or 0) - (page.right_margin or 0)
    if 0 < room < w:
        w, h = int(room), max(1, int(h * room / w))
    p = parse_xml(f'<w:p {nsdecls("w")}><w:pPr><w:keepNext/><w:jc w:val="center"/></w:pPr><w:r><w:drawing/></w:r></w:p>')
    p.find(qn("w:r")).find(qn("w:drawing")).append(doc.part.new_pic_inline(io.BytesIO(data), w, h))
    return p


def _build(doc, items, model, styles):
    out = []
    for kind, *x in items:
        if kind == "table":
            out += [_table(*x, styles["table"][0]), _paragraph(None, model=model)]  # two tables in a row need a paragraph in between
        elif kind == "picture":
            out.append(_picture(doc, x[0]))
        elif kind in ("text", "bold"):
            out.append(_paragraph(x[0], model=model, bold=kind == "bold"))
        else:
            style, sign = styles[kind]
            out.append(_paragraph(("•  " if sign else "") + x[0], style))
    return out or [_paragraph(None, model=model)]


def fill(template, values, blocks, title=""):
    """The filled .docx. values: {name: text}; blocks: {name: [block]}. The template has been through check()."""
    doc = Document(io.BytesIO(template))
    styles = _styles(doc)
    for p in _paragraphs(doc):  # the list is made before anything is put in
        text = "".join(t.text or "" for t in _texts(p))
        names = FIELD.findall(text)
        if not names:
            continue
        if names[0] in blocks:
            made = _build(doc, blocks[names[0]], p, styles)
            ends, starts = (p.find(f"{qn('w:pPr')}/{qn(x)}") is not None for x in BREAKS)
            last = made[-1]
            for el in reversed(made) if starts else made:
                p.addnext(el) if starts else p.addprevious(el)
            if ends or starts:  # stays, empty, for its break
                for t in _texts(p):
                    t.text = ""
            else:
                p.getparent().remove(p)
            if last.getparent().tag == qn("w:tc") and last.tag != qn("w:p"):
                last.addnext(OxmlElement("w:p"))
        else:
            _inline(p, values)
    for root in doc.element.iter(qn("w:fldChar")):  # Word brings the table of contents up to date when it opens the file
        code = "".join(t.text or "" for t in root.getparent().getparent().iter(qn("w:instrText")))
        if root.get(qn("w:fldCharType")) == "begin" and "TOC" in code:
            root.set(qn("w:dirty"), "true")
    core = doc.core_properties
    core.title, core.author, core.last_modified_by, core.comments = clean(title)[:250], "Sungur", "Sungur", ""
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


# ---------------- the template that comes with Sungur ----------------

def plain(title, details, sections):
    """A neutral template. details: [(label, text with names)]; sections: [(heading, level, name or "")]."""
    doc = Document()
    doc.styles["Normal"].font.name, doc.styles["Normal"].font.size = "Calibri", Pt(10.5)
    doc.sections[0].page_width, doc.sections[0].page_height = Cm(21), Cm(29.7)
    doc.sections[0].footer.paragraphs[0].text = "{{ case_number }}  ·  {{ version }}  ·  {{ class }}"
    doc.add_paragraph(title, style="Title")
    doc.add_paragraph("{{ customer }}", style="Subtitle")
    t = doc.add_table(rows=0, cols=2)
    t.style = "Table Grid"
    for label, text in details:
        row = t.add_row().cells
        row[0].text, row[1].text = label, text
        row[0].paragraphs[0].runs[0].bold = True
    for heading, level, name in sections:
        doc.add_heading(heading, level)
        if name:
            doc.add_paragraph("{{ %s }}" % name)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()
