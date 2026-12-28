from __future__ import annotations

import io
import math
from typing import Any

from PIL import Image, ImageDraw, ImageFont

# Chart renderer for downloadable Word reports. The app already depends on Pillow,
# so charts are drawn locally with the standard library + Pillow only (no extra
# runtime package and no external chart service).

CHART_KINDS = ("bars", "columns", "donut", "gauge", "radar", "stacked")
PALETTE = ["7C5CE6", "38BDF8", "34D399", "F5C451", "FF6A00", "FB7185", "2DD4BF", "C084FC", "94A3B8", "FACC15"]
BRAND = "7C5CE6"
TEXT = "#111827"
MUTED = "#6B7280"
GRID = "#E5E7EB"
TRACK = "#F1F2F6"
WHITE = "#FFFFFF"
PAD = 36
WIDTH = 1400

_FONT_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
    "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
    "C:/Windows/Fonts/segoeui.ttf",
    "C:/Windows/Fonts/segoeuib.ttf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
]
_FONT_CACHE: dict[tuple[int, bool], Any] = {}


def _norm_hex(value: Any) -> str | None:
    text = str(value or "").strip().lstrip("#")
    if len(text) == 6 and all(ch in "0123456789abcdefABCDEF" for ch in text):
        return text.upper()
    return None


def default_color(index: int) -> str:
    return PALETTE[index % len(PALETTE)]


def _font(size: int, bold: bool = False):
    key = (size, bold)
    if key in _FONT_CACHE:
        return _FONT_CACHE[key]
    candidates = list(_FONT_CANDIDATES)
    if bold:
        candidates.sort(key=lambda p: 0 if "bold" in p.lower() else 1)
    font = None
    for path in candidates:
        try:
            font = ImageFont.truetype(path, size=size)
            break
        except Exception:
            continue
    if font is None:
        try:
            font = ImageFont.load_default(size=size)
        except Exception:
            font = ImageFont.load_default()
    _FONT_CACHE[key] = font
    return font


class Art:
    """Small supersampled drawing helper (draws at 2x, then downsamples)."""

    def __init__(self, width: int, height: int, scale: int = 2, background: str = WHITE):
        self.width = width
        self.height = height
        self.scale = scale
        self.image = Image.new("RGBA", (width * scale, height * scale), background)
        self.draw = ImageDraw.Draw(self.image, "RGBA")

    def _s(self, v: float) -> int:
        return int(round(v * self.scale))

    def rect(self, x0: float, y0: float, x1: float, y1: float, fill: str | None = None, radius: float = 0, corners=None):
        box = [self._s(x0), self._s(y0), self._s(x1), self._s(y1)]
        if x1 <= x0 or y1 <= y0:
            return
        if radius:
            try:
                self.draw.rounded_rectangle(box, radius=self._s(radius), fill=fill, corners=corners)
            except TypeError:
                self.draw.rounded_rectangle(box, radius=self._s(radius), fill=fill)
        else:
            self.draw.rectangle(box, fill=fill)

    def ellipse(self, cx: float, cy: float, rx: float, ry: float | None = None, fill: str | None = None, outline: str | None = None, width: float = 1):
        ry = rx if ry is None else ry
        box = [self._s(cx - rx), self._s(cy - ry), self._s(cx + rx), self._s(cy + ry)]
        if outline:
            self.draw.ellipse(box, fill=fill, outline=outline, width=max(1, self._s(width)))
        else:
            self.draw.ellipse(box, fill=fill)

    def pieslice(self, cx: float, cy: float, r: float, start: float, end: float, fill: str):
        box = [self._s(cx - r), self._s(cy - r), self._s(cx + r), self._s(cy + r)]
        self.draw.pieslice(box, start=start, end=end, fill=fill)

    def arc(self, cx: float, cy: float, r: float, start: float, end: float, fill: str, width: float):
        box = [self._s(cx - r), self._s(cy - r), self._s(cx + r), self._s(cy + r)]
        self.draw.arc(box, start=start, end=end, fill=fill, width=max(1, self._s(width)))

    def line(self, points: list[tuple[float, float]], fill: str, width: float = 2):
        self.draw.line([(self._s(x), self._s(y)) for x, y in points], fill=fill, width=max(1, self._s(width)), joint="curve")

    def polygon(self, points: list[tuple[float, float]], fill: str | None = None, outline: str | None = None, width: float = 1):
        scaled = [(self._s(x), self._s(y)) for x, y in points]
        if fill:
            self.draw.polygon(scaled, fill=fill)
        if outline:
            self.draw.line(scaled + [scaled[0]], fill=outline, width=max(1, self._s(width)), joint="curve")

    def text(self, x: float, y: float, content: str, size: int = 22, fill: str = TEXT, bold: bool = False, anchor: str = "la"):
        self.draw.text((self._s(x), self._s(y)), str(content), font=_font(int(size * self.scale), bold), fill=fill, anchor=anchor)

    def text_width(self, content: str, size: int, bold: bool = False) -> float:
        return self.draw.textlength(str(content), font=_font(int(size * self.scale), bold)) / self.scale

    def finish(self) -> tuple[bytes, int, int]:
        image = self.image.convert("RGB").resize((self.width, self.height), Image.LANCZOS)
        buf = io.BytesIO()
        image.save(buf, format="PNG", optimize=True)
        return buf.getvalue(), self.width, self.height


def _truncate(text: str, max_width: float, size: int, art: Art, bold: bool = False) -> str:
    text = " ".join(str(text or "").split())
    if art.text_width(text, size, bold) <= max_width:
        return text
    out = text
    while len(out) > 1 and art.text_width(out + "…", size, bold) > max_width:
        out = out[:-1]
    return out.rstrip() + "…"


def _wrap(text: str, max_width: float, size: int, art: Art, max_lines: int = 2, bold: bool = False) -> list[str]:
    words = " ".join(str(text or "").split()).split(" ")
    lines: list[str] = []
    current = ""
    for word in words:
        trial = word if not current else f"{current} {word}"
        if art.text_width(trial, size, bold) <= max_width or not current:
            current = trial
        else:
            lines.append(current)
            current = word
        if len(lines) == max_lines:
            break
    if current and len(lines) < max_lines:
        lines.append(current)
    if not lines:
        return [""]
    if len(lines) == max_lines and " ".join(lines) != " ".join(words):
        lines[-1] = _truncate(lines[-1] + " …", max_width, size, art, bold)
    return [_truncate(line, max_width, size, art, bold) for line in lines]


def _fmt(value: float, maximum: float | None = None) -> str:
    def one(v: float) -> str:
        return str(int(v)) if float(v).is_integer() else f"{v:.2f}".rstrip("0").rstrip(".")

    text = one(value)
    if maximum is not None and maximum != 100:
        text = f"{text} / {one(maximum)}"
    return text


def _normalize_rows(rows: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i, row in enumerate(rows):
        if isinstance(row, dict):
            label = row.get("label")
            value = row.get("value")
            maximum = row.get("max")
            color = row.get("color")
        else:
            label = row[0] if len(row) > 0 else ""
            value = row[1] if len(row) > 1 else 0
            maximum = row[2] if len(row) > 2 else None
            color = row[3] if len(row) > 3 else None
        try:
            val = float(value)
        except (TypeError, ValueError):
            continue
        if not math.isfinite(val):
            continue
        try:
            mx = float(maximum) if maximum not in (None, "") else None
        except (TypeError, ValueError):
            mx = None
        if mx is not None and (not math.isfinite(mx) or mx <= 0):
            mx = None
        out.append({
            "label": str(label or "").strip() or "—",
            "value": max(0.0, val),
            "max": mx,
            "color": _norm_hex(color) or default_color(i),
        })
    return out


def _title_band(art: Art, title: str, y: int = PAD) -> int:
    if title:
        art.text(PAD, y, _truncate(title, WIDTH - 2 * PAD, 30, art, True), size=30, fill=TEXT, bold=True)
        return y + 54
    return y


def _render_bars(title: str, rows: list[dict[str, Any]]) -> tuple[bytes, int, int]:
    row_h = 46
    top = PAD + (54 if title else 0)
    height = top + len(rows) * row_h + PAD
    art = Art(WIDTH, height)
    y = _title_band(art, title)
    max_value = max([*(r["value"] for r in rows), *(r["max"] or 0 for r in rows), 1.0])
    label_w = 400
    bar_x0 = PAD + label_w + 24
    bar_x1 = WIDTH - PAD - 120
    for r in rows:
        cy = y + row_h / 2
        art.text(PAD, cy, _truncate(r["label"], label_w, 21, art), size=21, fill=TEXT, anchor="lm")
        art.rect(bar_x0, cy - 9, bar_x1, cy + 9, fill="#F1F2F6", radius=9)
        frac = min(1.0, r["value"] / max_value) if max_value else 0
        width = max(4.0, (bar_x1 - bar_x0) * frac)
        art.rect(bar_x0, cy - 9, bar_x0 + width, cy + 9, fill=f"#{r['color']}", radius=9)
        art.text(WIDTH - PAD, cy, _fmt(r["value"], r["max"]), size=19, fill=MUTED, anchor="rm")
        y += row_h
    return art.finish()


def _render_columns(title: str, rows: list[dict[str, Any]]) -> tuple[bytes, int, int]:
    plot_h = 300
    top = PAD + (54 if title else 0)
    plot_top = top + 40
    baseline = plot_top + plot_h
    height = baseline + 118 + PAD
    art = Art(WIDTH, height)
    _title_band(art, title)
    max_value = max([*(r["value"] for r in rows), *(r["max"] or 0 for r in rows), 1.0])
    x0 = PAD + 14
    x1 = WIDTH - PAD - 14
    slot = (x1 - x0) / max(1, len(rows))
    bar_w = min(78.0, slot * 0.58)
    # Soft grid lines and scale labels.
    for frac in (0.25, 0.5, 0.75, 1.0):
        gy = baseline - plot_h * frac
        art.line([(x0, gy), (x1, gy)], fill=GRID, width=1.5)
        art.text(x0 - 8, gy, _fmt(max_value * frac), size=16, fill=MUTED, anchor="rm")
    art.line([(x0, baseline), (x1, baseline)], fill="#CBD5E1", width=2)
    for i, r in enumerate(rows):
        cx = x0 + slot * (i + 0.5)
        frac = min(1.0, r["value"] / max_value) if max_value else 0
        bar_h = max(3.0, plot_h * frac) if r["value"] > 0 else 0.0
        if bar_h > 0:
            art.rect(cx - bar_w / 2, baseline - bar_h, cx + bar_w / 2, baseline, fill=f"#{r['color']}", radius=min(10, bar_w / 2.5))
        art.text(cx, baseline - bar_h - 8, _fmt(r["value"]), size=19, fill=TEXT, bold=True, anchor="mb")
        lines = _wrap(r["label"], slot - 10, 18, art, max_lines=2)
        ly = baseline + 14
        for line in lines:
            art.text(cx, ly, line, size=18, fill=MUTED, anchor="ma")
            ly += 23
    return art.finish()


def _render_donut(title: str, rows: list[dict[str, Any]]) -> tuple[bytes, int, int]:
    top = PAD + (54 if title else 0)
    content_h = max(360, len(rows) * 44 + 10)
    height = top + content_h + PAD
    art = Art(WIDTH, height)
    _title_band(art, title)
    cx, cy, outer, inner = 330.0, top + content_h / 2, 178.0, 108.0
    total = sum(r["value"] for r in rows)
    if total <= 0:
        art.ellipse(cx, cy, outer, fill=TRACK)
        art.ellipse(cx, cy, inner, fill=WHITE)
    else:
        angle = -90.0
        for r in rows:
            if r["value"] <= 0:
                continue
            sweep = max(0.6, 360.0 * r["value"] / total)
            art.pieslice(cx, cy, outer, angle, angle + sweep, f"#{r['color']}")
            angle += sweep
        art.ellipse(cx, cy, inner, fill=WHITE)
    art.text(cx, cy - 12, _fmt(total), size=44, fill=TEXT, bold=True, anchor="mm")
    art.text(cx, cy + 30, "total", size=20, fill=MUTED, anchor="mm")
    lx = 640.0
    ly = top + max(10.0, (content_h - len(rows) * 44) / 2)
    for r in rows:
        art.rect(lx, ly + 8, lx + 20, ly + 28, fill=f"#{r['color']}", radius=5)
        pct = (r["value"] / total * 100) if total > 0 else 0.0
        label = _truncate(r["label"], 480, 21, art)
        art.text(lx + 34, ly + 18, label, size=21, fill=TEXT, anchor="lm")
        art.text(WIDTH - PAD, ly + 18, f"{_fmt(r['value'])}  ({pct:.0f}%)", size=20, fill=MUTED, anchor="rm")
        ly += 44
    return art.finish()


def _render_gauge(title: str, rows: list[dict[str, Any]]) -> tuple[bytes, int, int]:
    top = PAD + (54 if title else 0)
    height = top + 400 + PAD
    art = Art(WIDTH, height)
    _title_band(art, title)
    row = rows[0]
    maximum = row["max"] or 100.0
    value = max(0.0, min(row["value"], maximum))
    frac = value / maximum if maximum > 0 else 0.0
    color = f"#{row['color']}"
    cx, cy, radius, thickness = WIDTH / 2, top + 310, 250.0, 54.0
    art.arc(cx, cy, radius, 180, 360, TRACK, thickness)
    if frac > 0:
        art.arc(cx, cy, radius, 180, 180 + 180 * frac, color, thickness)
        for ang in (180.0, 180.0 + 180 * frac):
            ex = cx + radius * math.cos(math.radians(ang))
            ey = cy + radius * math.sin(math.radians(ang))
            art.ellipse(ex, ey, thickness / 2, fill=color)
    art.text(cx, cy - 78, _fmt(row["value"]), size=92, fill=TEXT, bold=True, anchor="mm")
    art.text(cx, cy - 14, _truncate(row["label"], 760, 24, art), size=24, fill=MUTED, anchor="mm")
    art.text(cx - radius, cy + 38, "0", size=20, fill=MUTED, anchor="mm")
    art.text(cx + radius, cy + 38, _fmt(maximum), size=20, fill=MUTED, anchor="mm")
    return art.finish()


def _render_radar(title: str, rows: list[dict[str, Any]]) -> tuple[bytes, int, int]:
    top = PAD + (54 if title else 0)
    height = top + 520 + 60 + PAD
    art = Art(WIDTH, height)
    _title_band(art, title)
    n = len(rows)
    cx, cy, radius = WIDTH / 2, top + 270, 220.0
    angles = [-math.pi / 2 + (2 * math.pi * i / n) for i in range(n)]

    def point(i: int, frac: float) -> tuple[float, float]:
        return cx + radius * frac * math.cos(angles[i]), cy + radius * frac * math.sin(angles[i])

    for frac in (0.25, 0.5, 0.75, 1.0):
        pts = [point(i, frac) for i in range(n)]
        art.polygon(pts, outline=GRID if frac < 1 else "#CBD5E1", width=2)
    for i in range(n):
        art.line([(cx, cy), point(i, 1.0)], fill=GRID, width=1.5)
    data_pts = []
    for i, r in enumerate(rows):
        denom = r["max"] or max((x["value"] for x in rows), default=1) or 1
        frac = max(0.0, min(1.0, r["value"] / denom))
        data_pts.append(point(i, frac))
    color_hex = rows[0]["color"]
    r_c, g_c, b_c = int(color_hex[0:2], 16), int(color_hex[2:4], 16), int(color_hex[4:6], 16)
    art.polygon(data_pts, fill=(r_c, g_c, b_c, 60))
    art.polygon(data_pts, outline=f"#{color_hex}", width=4)
    for px, py in data_pts:
        art.ellipse(px, py, 6.5, fill=f"#{color_hex}")
    for i, r in enumerate(rows):
        ang = angles[i]
        cos, sin = math.cos(ang), math.sin(ang)
        lx = cx + (radius + 28) * cos
        ly = cy + (radius + 28) * sin
        anchor = "lm" if cos > 0.3 else "rm" if cos < -0.3 else "mm"
        label = _truncate(r["label"], 300, 22, art, True)
        value_text = _fmt(r["value"], r["max"])
        if sin < -0.5:
            art.text(lx, ly - 6, label, size=22, fill=TEXT, bold=True, anchor="mb")
            art.text(lx, ly - 30, value_text, size=19, fill=MUTED, anchor="mb")
        else:
            art.text(lx, ly - 10, label, size=22, fill=TEXT, bold=True, anchor="lm" if anchor != "mm" else "ma")
            art.text(lx, ly + 14, value_text, size=19, fill=MUTED, anchor="lm" if anchor != "mm" else "ma")
    return art.finish()


def _render_stacked(title: str, rows: list[dict[str, Any]]) -> tuple[bytes, int, int]:
    top = PAD + (54 if title else 0)
    bar_y = top + 30
    bar_h = 64
    per_row = 46
    cols = 2 if len(rows) > 4 else 1
    legend_rows = math.ceil(len(rows) / cols)
    height = bar_y + bar_h + 36 + legend_rows * per_row + PAD
    art = Art(WIDTH, height)
    _title_band(art, title)
    total = sum(r["value"] for r in rows)
    x0, x1 = float(PAD), float(WIDTH - PAD)
    art.rect(x0, bar_y, x1, bar_y + bar_h, fill=TRACK, radius=14)
    if total > 0:
        x = x0
        visible = [r for r in rows if r["value"] > 0]
        for idx, r in enumerate(visible):
            w = (x1 - x0) * r["value"] / total
            seg_x1 = min(x1, x + max(w, 3.0))
            first = idx == 0
            last = idx == len(visible) - 1
            art.rect(x, bar_y, seg_x1, bar_y + bar_h, fill=f"#{r['color']}", radius=14, corners=(first, last, last, first))
            x = seg_x1
    col_w = (WIDTH - 2 * PAD) / cols
    for i, r in enumerate(rows):
        col = i // legend_rows
        row_i = i % legend_rows
        lx = PAD + col * col_w
        ly = bar_y + bar_h + 44 + row_i * per_row
        art.rect(lx, ly, lx + 20, ly + 20, fill=f"#{r['color']}", radius=5)
        pct = (r["value"] / total * 100) if total > 0 else 0.0
        label = _truncate(r["label"], col_w - 200, 21, art)
        art.text(lx + 32, ly + 10, label, size=21, fill=TEXT, anchor="lm")
        art.text(lx + col_w - 24, ly + 10, f"{_fmt(r['value'])}  ({pct:.0f}%)", size=20, fill=MUTED, anchor="rm")
    return art.finish()


_RENDERERS = {
    "bars": _render_bars,
    "columns": _render_columns,
    "donut": _render_donut,
    "gauge": _render_gauge,
    "radar": _render_radar,
    "stacked": _render_stacked,
}


def render_chart_png(kind: str, title: str, rows: list[Any]) -> tuple[bytes, int, int] | None:
    """Render a report chart to PNG bytes. Returns (png, width, height) or None."""
    kind = (kind or "").strip().lower()
    renderer = _RENDERERS.get(kind)
    if renderer is None:
        return None
    data = _normalize_rows(rows or [])
    if not data:
        return None
    if kind in ("gauge", "radar") and len(data) < 3 and kind == "radar":
        return None
    if kind == "gauge" and len(data) > 1:
        data = data[:1]
    return renderer(title or "", data)
