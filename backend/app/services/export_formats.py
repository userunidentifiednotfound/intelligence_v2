from __future__ import annotations

import html
import io
import re
from typing import Any

from .chart_images import CHART_KINDS, render_chart_png

# HTML and PDF exporters for the same report Markdown that the DOCX exporter uses.
# They read only stored data that build_report already put in the Markdown.

BRAND = "7C5CE6"

LOGO_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="229 167 566 693" width="26" height="32" role="img" aria-label="DWI logo">'
    '<g fill="#7B5CE6">'
    '<rect x="269" y="392" width="62" height="238" rx="31"/>'
    '<rect x="368" y="287" width="62" height="449" rx="31"/>'
    '<rect x="480" y="207" width="62" height="613" rx="31"/>'
    '<rect x="594" y="287" width="62" height="449" rx="31"/>'
    '<rect x="693" y="392" width="62" height="238" rx="31"/>'
    "</g></svg>"
)


def _safe_name(title: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in title)[:80].strip("-") or "dwi-report"


def _parse_chart_rows(lines: list[str]) -> tuple[str, list[dict[str, Any]]]:
    title = ""
    start = 0
    if lines and "|" not in lines[0]:
        title = lines[0].strip()
        start = 1
    rows: list[dict[str, Any]] = []
    for raw in lines[start:]:
        raw = raw.strip()
        if not raw:
            continue
        parts = [p.strip() for p in raw.split("|")]
        if len(parts) < 2:
            continue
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
        rows.append({"label": parts[0], "value": value, "max": max_value, "color": color})
    return title, rows


def _split_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|") and not stripped.endswith("\\|"):
        stripped = stripped[:-1]
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", stripped)]


def _is_table_separator(line: str) -> bool:
    return bool(re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", line)) and "-" in line


# --------------------------------------------------------------------------- HTML

def _inline_html(text: str) -> str:
    out: list[str] = []
    last = 0
    pattern = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))")
    for m in pattern.finditer(text):
        out.append(html.escape(text[last:m.start()]))
        token = m.group(0)
        if token.startswith("**"):
            out.append(f"<strong>{html.escape(token[2:-2])}</strong>")
        elif token.startswith("`"):
            out.append(f"<code>{html.escape(token[1:-1])}</code>")
        else:
            match = re.match(r"^\[([^\]]+)\]\(([^)]+)\)$", token)
            if match:
                label, url = match.group(1), match.group(2)
                if url.startswith("http"):
                    out.append(f'<a href="{html.escape(url)}">{html.escape(label)}</a>')
                else:
                    out.append(html.escape(label))
            else:
                out.append(html.escape(token))
        last = m.end()
    out.append(html.escape(text[last:]))
    return "".join(out)


def _chart_html(kind: str, chart_title: str, rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    max_value = max([float(r["max"]) if r.get("max") else float(r["value"]) for r in rows] + [1.0]) or 1.0
    palette = ["7C5CE6", "38BDF8", "34D399", "F5C451", "FF6A00", "FB7185", "2DD4BF", "C084FC", "94A3B8", "FACC15"]
    parts = [f'<figure class="chart"><figcaption>{html.escape(chart_title)}</figcaption>']
    if kind == "columns":
        parts.append('<div class="columns">')
        for i, r in enumerate(rows):
            height = max(2.0, 100.0 * float(r["value"]) / max_value)
            color = r.get("color") or palette[i % len(palette)]
            parts.append(
                f'<div class="col"><div class="colval">{r["value"]:g}</div>'
                f'<div class="colbar" style="height:{height:.1f}%;background:#{color}"></div>'
                f'<div class="collabel">{html.escape(str(r["label"]))}</div></div>'
            )
        parts.append("</div>")
    elif kind == "donut":
        total = sum(float(r["value"]) for r in rows) or 1.0
        stops: list[str] = []
        acc = 0.0
        for i, r in enumerate(rows):
            color = r.get("color") or palette[i % len(palette)]
            start = 100.0 * acc / total
            acc += float(r["value"])
            end = 100.0 * acc / total
            stops.append(f"#{color} {start:.2f}% {end:.2f}%")
        parts.append('<div class="donutwrap"><div class="donut" style="background:conic-gradient(' + ",".join(stops) + ')"></div><ul class="legend">')
        for i, r in enumerate(rows):
            color = r.get("color") or palette[i % len(palette)]
            parts.append(f'<li><span class="dot" style="background:#{color}"></span>{html.escape(str(r["label"]))} <b>{r["value"]:g}</b></li>')
        parts.append("</ul></div>")
    elif kind in ("gauge", "radar"):
        if kind == "gauge":
            r = rows[0]
            maxv = float(r["max"] or 100)
            pct = min(100.0, 100.0 * float(r["value"]) / (maxv or 1))
            parts.append(
                f'<div class="gauge"><div class="gaugeval">{r["value"]:g}<span>/{maxv:g}</span></div>'
                f'<div class="track"><div class="fill" style="width:{pct:.1f}%"></div></div>'
                f'<div class="collabel">{html.escape(str(r["label"]))}</div></div>'
            )
        else:
            for i, r in enumerate(rows):
                width = max(2.0, 100.0 * float(r["value"]) / max_value)
                color = r.get("color") or palette[i % len(palette)]
                parts.append(
                    f'<div class="barrow"><span class="barlabel">{html.escape(str(r["label"]))}</span>'
                    f'<span class="track"><span class="fill" style="width:{width:.1f}%;background:#{color}"></span></span>'
                    f'<span class="barval">{r["value"]:g}</span></div>'
                )
    else:
        for i, r in enumerate(rows):
            width = max(2.0, 100.0 * float(r["value"]) / max_value)
            color = r.get("color") or palette[i % len(palette)]
            parts.append(
                f'<div class="barrow"><span class="barlabel">{html.escape(str(r["label"]))}</span>'
                f'<span class="track"><span class="fill" style="width:{width:.1f}%;background:#{color}"></span></span>'
                f'<span class="barval">{r["value"]:g}</span></div>'
            )
    parts.append("</figure>")
    return "".join(parts)


def markdown_to_html(title: str, markdown: str) -> str:
    """Render the report Markdown as one standalone HTML file with the DWI logo."""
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
        if stripped.startswith("```"):
            lang = stripped[3:].strip().lower()
            buf: list[str] = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            if lang in CHART_KINDS:
                chart_title, chart_rows = _parse_chart_rows(buf)
                body.append(_chart_html(lang, chart_title, chart_rows))
            elif buf:
                body.append(f"<pre><code>{html.escape(chr(10).join(buf))}</code></pre>")
            continue
        heading = re.match(r"^(#{1,3})\s+(.*)$", stripped)
        if heading:
            level = len(heading.group(1))
            text = heading.group(2).replace("**", "").strip()
            body.append(f"<h{level}>{html.escape(text)}</h{level}>")
            i += 1
            continue
        if stripped.startswith("|") and i + 1 < n and _is_table_separator(lines[i + 1]):
            headers = _split_table_row(lines[i])
            i += 2
            rows_data: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                rows_data.append(_split_table_row(lines[i]))
                i += 1
            head = "".join(f"<th>{_inline_html(h)}</th>" for h in headers)
            table_rows = "".join("<tr>" + "".join(f"<td>{_inline_html(c)}</td>" for c in r) + "</tr>" for r in rows_data)
            body.append(f"<table><thead><tr>{head}</tr></thead><tbody>{table_rows}</tbody></table>")
            continue
        if stripped.startswith(">"):
            buf = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip()[1:].strip())
                i += 1
            body.append(f"<blockquote>{_inline_html(' '.join(x for x in buf if x))}</blockquote>")
            continue
        if re.match(r"^\s*[-*]\s+", line):
            items = []
            while i < n and re.match(r"^\s*[-*]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*]\s+", "", lines[i]).strip())
                i += 1
            body.append("<ul>" + "".join(f"<li>{_inline_html(x)}</li>" for x in items) + "</ul>")
            continue
        if re.match(r"^\s*\d+\.\s+", line):
            items = []
            while i < n and re.match(r"^\s*\d+\.\s+", lines[i]):
                items.append(re.sub(r"^\s*\d+\.\s+", "", lines[i]).strip())
                i += 1
            body.append("<ol>" + "".join(f"<li>{_inline_html(x)}</li>" for x in items) + "</ol>")
            continue
        body.append(f"<p>{_inline_html(stripped)}</p>")
        i += 1

    css = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 32px 20px 64px; background: #f6f5fb; color: #1f2937;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; line-height: 1.55; }
main { max-width: 980px; margin: 0 auto; background: #fff; border: 1px solid #e5e7eb; border-radius: 14px; padding: 40px 44px; }
.brandhead { display: flex; align-items: center; gap: 12px; border-bottom: 2px solid #ede9fe; padding-bottom: 18px; margin-bottom: 26px; }
.brandhead .name { font-weight: 700; letter-spacing: 0.02em; color: #4c1d95; }
.brandhead .sub { color: #6b7280; font-size: 12px; }
h1 { font-size: 26px; color: #111827; margin: 18px 0 14px; }
h2 { font-size: 19px; color: #6d28d9; border-bottom: 1px solid #ede9fe; padding-bottom: 6px; margin: 30px 0 12px; }
h3 { font-size: 15px; color: #111827; margin: 22px 0 10px; }
p, li { font-size: 13.5px; }
table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 12.5px; }
th { background: #1f2937; color: #fff; text-align: left; padding: 7px 9px; }
td { border-bottom: 1px solid #e5e7eb; padding: 6px 9px; vertical-align: top; }
tbody tr:nth-child(even) td { background: #f9fafb; }
blockquote { margin: 12px 0; padding: 10px 14px; background: #f3f4f6; border-left: 3px solid #7c5ce6; font-style: italic; }
code { background: #f3f4f6; padding: 1px 4px; border-radius: 4px; font-size: 12px; }
pre { background: #f3f4f6; padding: 12px; border-radius: 8px; overflow-x: auto; }
a { color: #4f46e5; }
.chart { margin: 18px 0 26px; padding: 16px 18px; border: 1px solid #ede9fe; border-radius: 12px; background: #fcfbff; }
.chart figcaption { font-weight: 600; color: #4c1d95; margin-bottom: 14px; font-size: 13px; }
.barrow { display: flex; align-items: center; gap: 10px; margin: 6px 0; font-size: 12px; }
.barlabel { flex: 0 0 190px; color: #374151; }
.barval { flex: 0 0 54px; text-align: right; font-weight: 600; }
.track { flex: 1; height: 10px; background: #f1f2f6; border-radius: 999px; overflow: hidden; }
.fill { display: block; height: 100%; border-radius: 999px; background: #7c5ce6; }
.columns { display: flex; align-items: flex-end; gap: 14px; height: 210px; padding-top: 10px; }
.col { flex: 1; display: flex; flex-direction: column; justify-content: flex-end; align-items: center; height: 100%; gap: 5px; }
.colbar { width: 70%; min-height: 3px; border-radius: 6px 6px 0 0; }
.colval { font-size: 11px; font-weight: 600; }
.collabel { font-size: 10.5px; color: #4b5563; text-align: center; }
.donutwrap { display: flex; gap: 22px; align-items: center; flex-wrap: wrap; }
.donut { width: 160px; height: 160px; border-radius: 50%; -webkit-mask: radial-gradient(circle, transparent 46%, #000 47%); mask: radial-gradient(circle, transparent 46%, #000 47%); }
.legend { list-style: none; margin: 0; padding: 0; font-size: 12px; }
.legend li { display: flex; align-items: center; gap: 7px; margin: 4px 0; }
.dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
.gauge .gaugeval { font-size: 30px; font-weight: 700; color: #4c1d95; }
.gauge .gaugeval span { font-size: 14px; color: #6b7280; font-weight: 500; }
.gauge .track { height: 14px; margin: 8px 0; }
footer { max-width: 980px; margin: 18px auto 0; color: #6b7280; font-size: 11px; text-align: center; }
@media print { body { background: #fff; padding: 0; } main { border: 0; border-radius: 0; padding: 0; } }
"""

    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>{css}</style></head><body><main>"
        f'<div class="brandhead">{LOGO_SVG}<div><div class="name">DWI — Dark Web Intelligence</div>'
        '<div class="sub">Confidential intelligence report</div></div></div>'
        + "".join(body)
        + "</main><footer>Generated by DWI — Dark Web Intelligence. All facts come from stored collection records.</footer></body></html>"
    )


# ---------------------------------------------------------------------------- PDF

_LATIN_MAP = {
    "\u2014": "-", "\u2013": "-", "\u2012": "-", "\u2192": "->", "\u2190": "<-",
    "\u2022": "-", "\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'",
    "\u00a0": " ", "\u2026": "...", "\u00d7": "x", "\u2713": "yes",
}


def _latin(value: Any) -> str:
    text = str(value if value is not None else "")
    for src, dst in _LATIN_MAP.items():
        text = text.replace(src, dst)
    return text.encode("latin-1", "replace").decode("latin-1")


def _plain(value: str) -> str:
    text = re.sub(r"\*\*([^*]+)\*\*", r"\1", value)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 (\2)", text)
    return _latin(text)


def markdown_to_pdf(title: str, markdown: str) -> bytes:
    """Render the report Markdown as a PDF with Pillow charts and the DWI logo."""
    from fpdf import FPDF

    class Report(FPDF):
        def footer(self) -> None:
            self.set_y(-14)
            self.set_font("Helvetica", "", 8)
            self.set_text_color(107, 114, 128)
            self.cell(0, 8, _latin("DWI - Dark Web Intelligence   |   Page ") + str(self.page_no()), align="C")

    pdf = Report(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(15, 15, 15)
    pdf.set_title(_plain(title))
    pdf.set_creator("DWI - Dark Web Intelligence")
    pdf.add_page()

    logo = None
    try:
        from pathlib import Path

        logo_path = Path(__file__).resolve().parent.parent / "assets" / "dwi-logo.png"
        if logo_path.exists():
            logo = logo_path.read_bytes()
    except Exception:
        logo = None
    if logo:
        try:
            pdf.image(io.BytesIO(logo), x=15, y=15, w=13)
        except Exception:
            pass
    pdf.set_xy(31, 16)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(76, 29, 149)
    pdf.cell(0, 6, _latin("DWI - Dark Web Intelligence"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(31)
    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(107, 114, 128)
    pdf.cell(0, 5, _latin("Confidential intelligence report"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_draw_color(237, 233, 254)
    pdf.set_line_width(0.6)
    pdf.line(15, pdf.get_y() + 3, 195, pdf.get_y() + 3)
    pdf.ln(9)
    pdf.set_text_color(31, 41, 55)

    def heading(text: str, level: int) -> None:
        size = 18 if level == 1 else 13 if level == 2 else 10.5
        color = (17, 24, 39) if level == 1 else (109, 40, 217) if level == 2 else (17, 24, 39)
        pdf.ln(2 if level == 1 else 3)
        pdf.set_font("Helvetica", "B", size)
        pdf.set_text_color(*color)
        pdf.multi_cell(0, max(6, size * 0.55), _plain(text), new_x="LMARGIN", new_y="NEXT")
        if level == 2:
            pdf.set_draw_color(237, 233, 254)
            pdf.line(15, pdf.get_y() + 1, 195, pdf.get_y() + 1)
            pdf.ln(2)
        pdf.set_text_color(31, 41, 55)
        pdf.ln(1)

    def paragraph(text: str, *, indent: float = 0, bold: bool = False, italic: bool = False, size: float = 9.5) -> None:
        pdf.set_font("Helvetica", "BI" if bold and italic else "B" if bold else "I" if italic else "", size)
        pdf.set_text_color(31, 41, 55)
        if indent:
            pdf.set_x(15 + indent)
        pdf.multi_cell(0 if not indent else 180 - indent, size * 0.52, _plain(text), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1.2)

    def table(headers: list[str], rows_data: list[list[str]]) -> None:
        from fpdf.fonts import FontFace

        pdf.set_font("Helvetica", "", 8)
        widths = [1] * len(headers)
        try:
            with pdf.table(col_widths=widths, text_align="LEFT", line_height=pdf.font_size * 1.45,
                           headings_style=FontFace(emphasis="BOLD", fill_color=(31, 41, 55), color=(255, 255, 255)),
                           borders_layout="HORIZONTAL_LINES", cell_fill_color=(249, 250, 251), cell_fill_mode="ROWS") as t:
                for r in [headers] + rows_data:
                    row = t.row()
                    for cell in r:
                        row.cell(_plain(str(cell if cell is not None else ""))[:600])
        except Exception:
            for r in [headers] + rows_data:
                pdf.multi_cell(0, 4.4, _plain(" | ".join(str(c) for c in r))[:900], new_x="LMARGIN", new_y="NEXT")
        pdf.ln(3)

    def chart(kind: str, chart_title: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        try:
            rendered = render_chart_png(kind, chart_title, rows)
        except Exception:
            rendered = None
        if not rendered:
            return
        png, px_w, px_h = rendered
        width_mm = 180.0
        height_mm = width_mm * px_h / max(1, px_w)
        if pdf.get_y() + height_mm > 279:
            pdf.add_page()
        try:
            pdf.image(io.BytesIO(png), x=15, y=pdf.get_y(), w=width_mm)
        except Exception:
            return
        pdf.set_y(pdf.get_y() + height_mm + 4)

    lines = (markdown or "").replace("\r\n", "\n").split("\n")
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("```"):
            lang = stripped[3:].strip().lower()
            buf: list[str] = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            if lang in CHART_KINDS:
                chart_title, chart_rows = _parse_chart_rows(buf)
                chart(lang, chart_title, chart_rows)
            else:
                for code_line in buf or [""]:
                    pdf.set_font("Courier", "", 7.5)
                    pdf.set_fill_color(243, 244, 246)
                    pdf.multi_cell(0, 3.8, _plain(code_line), fill=True, new_x="LMARGIN", new_y="NEXT")
                pdf.ln(2)
            continue
        h = re.match(r"^(#{1,3})\s+(.*)$", stripped)
        if h:
            heading(h.group(2).replace("**", ""), len(h.group(1)))
            i += 1
            continue
        if stripped.startswith("|") and i + 1 < n and _is_table_separator(lines[i + 1]):
            headers = _split_table_row(lines[i])
            i += 2
            rows_data: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                rows_data.append(_split_table_row(lines[i]))
                i += 1
            table(headers, rows_data)
            continue
        if stripped.startswith(">"):
            buf = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip()[1:].strip())
                i += 1
            paragraph(" ".join(x for x in buf if x), indent=0, italic=True)
            continue
        if re.match(r"^\s*[-*]\s+", line):
            while i < n and re.match(r"^\s*[-*]\s+", lines[i]):
                item = re.sub(r"^\s*[-*]\s+", "", lines[i]).strip()
                pdf.set_x(18)
                paragraph("- " + item, indent=3)
                i += 1
            pdf.ln(0.5)
            continue
        if re.match(r"^\s*\d+\.\s+", line):
            while i < n and re.match(r"^\s*\d+\.\s+", lines[i]):
                paragraph(lines[i].strip(), indent=3)
                i += 1
            continue
        paragraph(stripped)
        i += 1

    out = pdf.output()
    return bytes(out)
