from __future__ import annotations

import io
import re
import zipfile
from datetime import datetime, timezone
from xml.sax.saxutils import escape, quoteattr

# WordprocessingML helpers. The file is built with the Python standard library so
# the app does not need an external office suite or extra runtime package.

CONTENT_WIDTH = 10000  # twips available inside the page margins
DEFAULT_COLOR = "1F2937"
ORANGE = "C2410C"
MUTED = "6B7280"
BORDER = "D1D5DB"


def _xml_attr(value: str) -> str:
    return quoteattr(str(value))


def _run(text: str, bold: bool = False, italic: bool = False, color: str | None = None, size: int | None = None, font: str | None = None, underline: bool = False) -> str:
    props: list[str] = []
    # Order of w:rPr children follows the WordprocessingML schema.
    if font:
        props.append(f'<w:rFonts w:ascii={_xml_attr(font)} w:hAnsi={_xml_attr(font)}/>')
    if bold:
        props.append("<w:b/><w:bCs/>")
    if italic:
        props.append("<w:i/><w:iCs/>")
    if color:
        props.append(f'<w:color w:val={_xml_attr(color)}/>')
    if size:
        props.append(f'<w:sz w:val="{int(size)}"/><w:szCs w:val="{int(size)}"/>')
    if underline:
        props.append('<w:u w:val="single"/>')
    rpr = f"<w:rPr>{''.join(props)}</w:rPr>" if props else ""
    text = str(text).replace("\t", "    ")
    return f'<w:r>{rpr}<w:t xml:space="preserve">{escape(text)}</w:t></w:r>'


_INLINE_RE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))")


def _inline_runs(text: str, bold: bool = False, italic: bool = False, color: str | None = None, size: int | None = None, font: str | None = None) -> str:
    parts: list[str] = []
    last = 0
    for m in _INLINE_RE.finditer(text):
        if m.start() > last:
            parts.append(_run(text[last:m.start()], bold, italic, color, size, font))
        tok = m.group(0)
        if tok.startswith("**"):
            parts.append(_run(tok[2:-2], True, italic, color, size, font))
        elif tok.startswith("`"):
            parts.append(_run(tok[1:-1], bold, italic, "7C2D12", size, "Consolas"))
        else:
            mm = re.match(r"^\[([^\]]+)\]\(([^)]+)\)$", tok)
            if mm:
                label, url = mm.group(1), mm.group(2)
                parts.append(_run(label, bold, italic, "1D4ED8", size, font, underline=True))
                if label.strip() != url.strip() and url.startswith("http"):
                    parts.append(_run(f" ({url})", bold, italic, MUTED, size, font))
        last = m.end()
    if last < len(text):
        parts.append(_run(text[last:], bold, italic, color, size, font))
    return "".join(parts) or _run("", bold, italic, color, size, font)


def _paragraph(text: str = "", *, bold: bool = False, italic: bool = False, color: str | None = DEFAULT_COLOR, size: int = 21, font: str | None = None,
               align: str | None = None, shading: str | None = None, before: int = 0, after: int = 120, indent: int = 0, hanging: int = 0,
               keep_next: bool = False, bottom_border: str | None = None, inline: bool = True) -> str:
    # Order of w:pPr children follows the WordprocessingML schema.
    ppr: list[str] = []
    if keep_next:
        ppr.append("<w:keepNext/>")
    if bottom_border:
        ppr.append(f'<w:pBdr><w:bottom w:val="single" w:sz="6" w:space="4" w:color={_xml_attr(bottom_border)}/></w:pBdr>')
    if shading:
        ppr.append(f'<w:shd w:val="clear" w:color="auto" w:fill={_xml_attr(shading)}/>')
    ppr.append(f'<w:spacing w:before="{int(before)}" w:after="{int(after)}"/>')
    if indent or hanging:
        attrs = []
        if indent:
            attrs.append(f'w:left="{int(indent)}"')
        if hanging:
            attrs.append(f'w:hanging="{int(hanging)}"')
        ppr.append(f"<w:ind {' '.join(attrs)}/>")
    if align:
        ppr.append(f'<w:jc w:val={_xml_attr(align)}/>')
    content = _inline_runs(text, bold, italic, color, size, font) if inline else _run(text, bold, italic, color, size, font)
    return f"<w:p><w:pPr>{''.join(ppr)}</w:pPr>{content}</w:p>"


def _cell(text: str, *, width: int, bold: bool = False, fill: str | None = None, color: str | None = DEFAULT_COLOR,
          size: int = 16, align: str | None = None, border: bool = True, inline: bool = True) -> str:
    # Order: tcW, tcBorders, shd, tcMar, vAlign.
    tcpr: list[str] = [f'<w:tcW w:w="{int(width)}" w:type="dxa"/>']
    if not border:
        tcpr.append('<w:tcBorders><w:top w:val="nil"/><w:left w:val="nil"/><w:bottom w:val="nil"/><w:right w:val="nil"/></w:tcBorders>')
    if fill:
        tcpr.append(f'<w:shd w:val="clear" w:color="auto" w:fill={_xml_attr(fill)}/>')
    tcpr.append('<w:tcMar><w:top w:w="40" w:type="dxa"/><w:left w:w="70" w:type="dxa"/><w:bottom w:w="40" w:type="dxa"/><w:right w:w="70" w:type="dxa"/></w:tcMar>')
    tcpr.append('<w:vAlign w:val="center"/>')
    if border:
        para = _paragraph(text, bold=bold, color=color, size=size, align=align, after=0, inline=inline)
    else:
        para = _paragraph(text, bold=bold, color=color, size=size, align=align, after=0, inline=inline)
    return f"<w:tc><w:tcPr>{''.join(tcpr)}</w:tcPr>{para}</w:tc>"


def _table(headers: list[str], rows_data: list[list[str]], widths: list[int] | None = None) -> str:
    if not rows_data:
        return ""
    ncols = max(1, len(headers))
    if widths is None or len(widths) != ncols:
        widths = [CONTENT_WIDTH // ncols] * ncols
    else:
        total = sum(widths) or 1
        widths = [int(w * CONTENT_WIDTH / total) for w in widths]
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    out = [
        "<w:tbl><w:tblPr>",
        f'<w:tblW w:w="{CONTENT_WIDTH}" w:type="dxa"/>',
        f'<w:tblBorders><w:top w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/><w:left w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/>'
        f'<w:bottom w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/><w:right w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/><w:insideV w:val="single" w:sz="4" w:space="0" w:color="{BORDER}"/></w:tblBorders>',
        '<w:tblLayout w:type="fixed"/>',
        "<w:tblCellMar><w:top w:w=\"40\" w:type=\"dxa\"/><w:left w:w=\"70\" w:type=\"dxa\"/><w:bottom w:w=\"40\" w:type=\"dxa\"/><w:right w:w=\"70\" w:type=\"dxa\"/></w:tblCellMar>",
        "</w:tblPr>",
        f"<w:tblGrid>{grid}</w:tblGrid>",
        "<w:tr><w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>",
    ]
    for h, w in zip(headers, widths):
        out.append(_cell(str(h), width=w, bold=True, fill="111827", color="FFFFFF", size=15))
    out.append("</w:tr>")
    for ri, row in enumerate(rows_data):
        out.append("<w:tr><w:trPr><w:cantSplit/></w:trPr>")
        fill = "F9FAFB" if ri % 2 else None
        for ci, w in enumerate(widths):
            val = row[ci] if ci < len(row) else ""
            out.append(_cell("—" if val is None or val == "" else str(val), width=w, fill=fill, size=15))
        out.append("</w:tr>")
    out.append("</w:tbl>")
    out.append(_paragraph("", after=80))
    return "".join(out)


def _parse_bar_rows(lines: list[str]) -> tuple[str, list[dict]]:
    title = ""
    start = 0
    if lines and "|" not in lines[0]:
        title = lines[0].strip()
        start = 1
    rows: list[dict] = []
    for raw in lines[start:]:
        raw = raw.strip()
        if not raw:
            continue
        parts = [p.strip() for p in raw.split("|")]
        if len(parts) < 2:
            continue
        label = parts[0]
        try:
            value = float(parts[1])
        except ValueError:
            continue
        max_value = None
        if len(parts) > 2 and parts[2]:
            try:
                max_value = float(parts[2])
            except ValueError:
                max_value = None
        color = None
        if len(parts) > 3 and re.fullmatch(r"#?[0-9A-Fa-f]{6}", parts[3]):
            color = parts[3].lstrip("#").upper()
        rows.append({"label": label, "value": value, "max": max_value, "color": color})
    return title, rows


def _fmt_num(v: float) -> str:
    if float(v).is_integer():
        return str(int(v))
    return f"{v:.2f}".rstrip("0").rstrip(".")


def _bar_chart(lines: list[str]) -> str:
    title, rows = _parse_bar_rows(lines)
    if not rows:
        return ""
    fallback_max = max((r["value"] for r in rows), default=1.0) or 1.0
    segments = 20
    label_w = 2900
    seg_w = 220
    value_w = CONTENT_WIDTH - label_w - segments * seg_w
    out: list[str] = []
    if title:
        out.append(_paragraph(title, bold=True, color="111827", size=21, after=80, keep_next=True))
    widths = [label_w] + [seg_w] * segments + [value_w]
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    out.append(
        '<w:tbl><w:tblPr><w:tblW w:w="' + str(CONTENT_WIDTH) + '" w:type="dxa"/>'
        '<w:tblBorders><w:top w:val="nil"/><w:left w:val="nil"/><w:bottom w:val="nil"/><w:right w:val="nil"/>'
        '<w:insideH w:val="nil"/><w:insideV w:val="nil"/></w:tblBorders>'
        '<w:tblLayout w:type="fixed"/></w:tblPr>'
        f'<w:tblGrid>{grid}</w:tblGrid>'
    )
    for r in rows:
        denom = r["max"] if r["max"] and r["max"] > 0 else fallback_max
        pct = max(0.0, min(100.0, (r["value"] / denom) * 100.0))
        filled = int(round(pct / 100.0 * segments))
        color = r["color"] or "FF6A00"
        out.append("<w:tr><w:trPr><w:cantSplit/></w:trPr>")
        out.append(_cell(r["label"], width=label_w, border=False, size=16, inline=False))
        for s in range(segments):
            fill = color if s < filled else "E5E7EB"
            out.append(_cell("", width=seg_w, fill=fill, border=False, size=8, inline=False))
        value_text = _fmt_num(r["value"])
        if r["max"] is not None and r["max"] != 100:
            value_text = f"{_fmt_num(r['value'])} / {_fmt_num(r['max'])}"
        out.append(_cell(value_text, width=value_w, border=False, size=15, align="right", color=MUTED, inline=False))
        out.append("</w:tr>")
    out.append("</w:tbl>")
    out.append(_paragraph("", after=80))
    return "".join(out)


def _split_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|") and not stripped.endswith("\\|"):
        stripped = stripped[:-1]
    cells = re.split(r"(?<!\\)\|", stripped)
    return [c.strip().replace("\\|", "|") for c in cells]


def _is_table_separator(line: str) -> bool:
    return bool(re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", line)) and "-" in line


def markdown_to_docx(title: str, markdown: str) -> bytes:
    """Convert the report Markdown (headings, tables, lists, bar charts) to DOCX bytes."""
    lines = (markdown or "").replace("\r\n", "\n").split("\n")
    body: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        # Fenced blocks: bar charts or code.
        if stripped.startswith("```"):
            lang = stripped[3:].strip().lower()
            buf: list[str] = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            if lang == "bars":
                body.append(_bar_chart(buf))
            else:
                for cl in buf or [""]:
                    body.append(_paragraph(cl, font="Consolas", size=16, color="374151", shading="F3F4F6", after=20, inline=False))
                body.append(_paragraph("", after=80))
            continue
        # Headings.
        h = re.match(r"^(#{1,3})\s+(.*)$", stripped)
        if h:
            level = len(h.group(1))
            text = h.group(2).replace("**", "").strip()
            if level == 1:
                body.append(_paragraph(text, bold=True, size=36, color="111827", after=160, bottom_border="FF6A00"))
            elif level == 2:
                body.append(_paragraph(text, bold=True, size=26, color=ORANGE, before=220, after=100, keep_next=True, bottom_border="FED7AA"))
            else:
                body.append(_paragraph(text, bold=True, size=22, color="111827", before=140, after=80, keep_next=True))
            i += 1
            continue
        # Markdown table.
        if stripped.startswith("|") and i + 1 < n and _is_table_separator(lines[i + 1]):
            headers = _split_table_row(lines[i])
            i += 2
            rows_data: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                rows_data.append(_split_table_row(lines[i]))
                i += 1
            body.append(_table(headers, rows_data))
            continue
        # Block quote.
        if stripped.startswith(">"):
            buf = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip()[1:].strip())
                i += 1
            body.append(_paragraph(" ".join(x for x in buf if x), italic=True, color="374151", shading="F3F4F6", before=60, after=140))
            continue
        # Bullet list.
        if re.match(r"^\s*[-*]\s+", line):
            while i < n and re.match(r"^\s*[-*]\s+", lines[i]):
                item = re.sub(r"^\s*[-*]\s+", "", lines[i]).strip()
                body.append(_paragraph("•  " + item, indent=300, hanging=220, after=40))
                i += 1
            body.append(_paragraph("", after=60))
            continue
        # Numbered list.
        if re.match(r"^\s*\d+\.\s+", line):
            while i < n and re.match(r"^\s*\d+\.\s+", lines[i]):
                item = lines[i].strip()
                body.append(_paragraph(item, indent=300, hanging=260, after=40))
                i += 1
            body.append(_paragraph("", after=60))
            continue
        # Plain paragraph line.
        body.append(_paragraph(stripped, size=21, after=120))
        i += 1

    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<w:body>"
        + "".join(body)
        + '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1080" w:right="900" w:bottom="1080" w:left="900" w:header="600" w:footer="600" w:gutter="0"/></w:sectPr>'
        "</w:body></w:document>"
    )
    styles = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii=\"Calibri\" w:hAnsi=\"Calibri\"/><w:sz w:val=\"21\"/><w:szCs w:val=\"21\"/></w:rPr></w:rPrDefault>"
        '<w:pPrDefault><w:pPr><w:spacing w:after="120"/></w:pPr></w:pPrDefault></w:docDefaults>'
        '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
        "</w:styles>"
    )
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    escaped_title = escape(title or "DWI Report")
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
        '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
        '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>'
        "</Relationships>"
    )
    document_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        "</Relationships>"
    )
    core = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
        'xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f"<dc:title>{escaped_title}</dc:title><dc:creator>DWI — Dark Web Intelligence</dc:creator>"
        f'<dcterms:created xsi:type="dcterms:W3CDTF">{now}</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">{now}</dcterms:modified>'
        "</cp:coreProperties>"
    )
    app = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
        'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
        "<Application>DWI — Dark Web Intelligence</Application></Properties>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", root_rels)
        z.writestr("word/document.xml", document)
        z.writestr("word/styles.xml", styles)
        z.writestr("word/_rels/document.xml.rels", document_rels)
        z.writestr("docProps/core.xml", core)
        z.writestr("docProps/app.xml", app)
    return buf.getvalue()
