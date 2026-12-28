from __future__ import annotations

import base64
import io
import math
import re

import numpy as np
from PIL import Image, UnidentifiedImageError

try:
    import resvg_py
except Exception:  # pragma: no cover - optional at import time
    resvg_py = None

ALLOWED_LOGO_TYPES = {
    "image/png": "PNG",
    "image/jpeg": "JPEG",
    "image/jpg": "JPEG",
    "image/webp": "WEBP",
    "image/svg+xml": "SVG",
}
SVG_CONTENT_TYPES = {"image/svg+xml", "image/svg"}
RASTER_CONTENT_TYPES = {"image/png", "image/jpeg", "image/jpg", "image/webp"}
RASTER_FORMAT_TYPES = {
    "png": "image/png",
    "jpeg": "image/jpeg",
    "jpg": "image/jpeg",
    "webp": "image/webp",
    "gif": "image/gif",
    "bmp": "image/bmp",
}
MAX_IMAGE_PIXELS = 30_000_000
MAX_SVG_BYTES = 2_000_000
MAX_SVG_SIDE = 1024

# Precompute the 8 low-frequency DCT-II basis vectors for a 32-point signal.
_N = 32
_K = 8
_C = np.zeros((_K, _N), dtype=np.float64)
for _k in range(_K):
    for _n in range(_N):
        _C[_k, _n] = math.cos(math.pi * (2 * _n + 1) * _k / (2 * _N))
    _C[_k, :] *= math.sqrt(2.0 / _N)
_C[0, :] *= 1.0 / math.sqrt(2.0)


def _svg_text(data: bytes) -> str | None:
    if not data or len(data) > MAX_SVG_BYTES:
        return None
    head = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if not (
        head.startswith(b"<svg")
        or (head.startswith(b"<?xml") and b"<svg" in data[:16384].lower())
        or (head.startswith(b"<!--") and b"<svg" in data[:16384].lower())
    ):
        return None
    return data.decode("utf-8", "ignore")


def looks_like_svg(data: bytes) -> bool:
    return _svg_text(data) is not None


def _svg_dimensions(text: str) -> tuple[float, float] | None:
    m = re.search(r'viewBox\s*=\s*["\']\s*[-0-9.]+[\s,]+[-0-9.]+[\s,]+([0-9.]+)[\s,]+([0-9.]+)', text, re.I)
    if m:
        w, h = float(m.group(1)), float(m.group(2))
        if w > 0 and h > 0:
            return w, h
    m = re.search(
        r'<svg[^>]*\bwidth\s*=\s*["\']([0-9.]+)(?:px)?["\'][^>]*\bheight\s*=\s*["\']([0-9.]+)(?:px)?["\']',
        text,
        re.I | re.S,
    )
    if m:
        w, h = float(m.group(1)), float(m.group(2))
        if w > 0 and h > 0:
            return w, h
    return None


def _embedded_svg_raster(text: str) -> tuple[bytes, str] | None:
    """Handle favicon-style SVGs that only wrap one embedded base64 PNG/JPEG/WebP."""
    stripped = re.sub(r"<\?xml[^>]*\?>|<!--.*?-->|<!DOCTYPE[^>]*>", "", text, flags=re.S | re.I)
    if re.search(r"<(path|rect|circle|ellipse|polygon|polyline|line|text|textPath|use|g|foreignObject|script)\b", stripped, re.I):
        return None
    images = re.findall(r"data:image/(png|jpe?g|webp);base64,([A-Za-z0-9+/=\s]+)", stripped, flags=re.I)
    if len(images) != 1:
        return None
    _kind, payload = images[0]
    try:
        raw = base64.b64decode(re.sub(r"\s+", "", payload))
        img = Image.open(io.BytesIO(raw))
        img.load()
    except Exception:
        return None
    fmt = (img.format or "").lower()
    if fmt not in ("png", "jpeg", "webp") or img.width * img.height > MAX_IMAGE_PIXELS:
        return None
    return raw, fmt


def svg_to_raster(data: bytes) -> tuple[bytes, str]:
    """Rasterize SVG bytes to a browser-safe image. Returns (image_bytes, format)."""
    text = _svg_text(data)
    if text is None:
        raise ValueError("File is not a readable SVG image.")
    embedded = _embedded_svg_raster(text)
    if embedded is not None:
        return embedded
    if resvg_py is None:
        raise ValueError("SVG images are not supported on this server.")
    kwargs: dict = {"svg_string": text, "skip_system_fonts": True}
    dims = _svg_dimensions(text)
    if dims:
        w, h = dims
        scale = MAX_SVG_SIDE / max(w, h)
        kwargs["width"] = max(1, int(round(w * scale)))
        kwargs["height"] = max(1, int(round(h * scale)))
    else:
        kwargs["width"] = 512
    try:
        png = resvg_py.svg_to_bytes(**kwargs)
    except Exception as exc:
        raise ValueError("SVG could not be rendered.") from exc
    if not isinstance(png, (bytes, bytearray)) or len(png) < 32:
        raise ValueError("SVG could not be rendered.")
    png = bytes(png)
    try:
        img = Image.open(io.BytesIO(png))
        img.load()
    except Exception as exc:
        raise ValueError("SVG could not be rendered.") from exc
    if img.width * img.height > MAX_IMAGE_PIXELS:
        raise ValueError("Image dimensions are too large.")
    return png, "png"


def sniff_image_type(data: bytes) -> str | None:
    """Return an image MIME type from file bytes, including SVG."""
    if looks_like_svg(data):
        return "image/svg+xml"
    if not data or len(data) > 8_000_000:
        return None
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception:
        return None
    if img.width * img.height > MAX_IMAGE_PIXELS:
        return None
    return RASTER_FORMAT_TYPES.get((img.format or "").lower())


def normalize_logo_image(data: bytes, declared_type: str | None = None) -> tuple[bytes, str]:
    """Return store-ready image bytes and content type. SVG input becomes a raster image."""
    ctype = (declared_type or "").split(";")[0].strip().lower()
    if looks_like_svg(data) or ctype in SVG_CONTENT_TYPES:
        raw, fmt = svg_to_raster(data)
        mapped = RASTER_FORMAT_TYPES.get(fmt, "image/png")
        if mapped not in RASTER_CONTENT_TYPES:
            raise ValueError("File is not a readable image.")
        return raw, mapped
    if len(data) > 8_000_000:
        raise ValueError("Image is too large.")
    sniffed = sniff_image_type(data)
    if sniffed is None:
        raise ValueError("File is not a readable image.")
    return data, (ctype if ctype in RASTER_CONTENT_TYPES else sniffed)


def filename_for_content_type(filename: str, content_type: str) -> str:
    stem = (filename or "logo").rsplit("/", 1)[-1]
    ext = {
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/jpg": ".jpg",
        "image/webp": ".webp",
    }.get((content_type or "").lower(), ".png")
    root = stem.rsplit(".", 1)[0] if "." in stem else stem
    return ((root or "logo")[:255]) + ext


def _load_image(image_bytes: bytes, max_pixels: int = MAX_IMAGE_PIXELS) -> Image.Image:
    if len(image_bytes) > 8_000_000:
        raise ValueError("Image is too large.")
    if looks_like_svg(image_bytes):
        image_bytes, _fmt = svg_to_raster(image_bytes)
    try:
        img = Image.open(io.BytesIO(image_bytes))
        img.load()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ValueError("File is not a readable image.") from exc
    if img.width * img.height > max_pixels:
        raise ValueError("Image dimensions are too large.")
    return img


def _flatten_alpha(img: Image.Image) -> Image.Image:
    if img.mode in ("RGBA", "LA"):
        background = Image.new("RGBA", img.size, (255, 255, 255, 255))
        background.alpha_composite(img.convert("RGBA"))
        return background.convert("L")
    return img.convert("L")


def compute_phash(image_bytes: bytes) -> tuple[str, int, int]:
    img = _load_image(image_bytes)
    width, height = img.size
    gray = _flatten_alpha(img).resize((_N, _N), Image.Resampling.LANCZOS)
    pixels = np.asarray(gray, dtype=np.float64)
    dct = _C @ pixels @ _C.T
    flat = dct.flatten()
    median = float(np.median(flat))
    bits = 0
    for value in flat:
        bits = (bits << 1) | (1 if value > median else 0)
    return f"{bits:016x}", width, height


def hamming_distance(hash_a: str, hash_b: str) -> int:
    try:
        return (int(hash_a, 16) ^ int(hash_b, 16)).bit_count()
    except ValueError:
        return 64


def hash_similarity(hash_a: str, hash_b: str) -> tuple[int, float]:
    dist = hamming_distance(hash_a, hash_b)
    return dist, round(max(0.0, 1.0 - dist / 64.0), 3)


def is_image_bytes(data: bytes) -> tuple[bool, str | None]:
    try:
        if looks_like_svg(data):
            raw, _fmt = svg_to_raster(data)
            _load_image(raw)
            return True, "svg"
        img = _load_image(data)
        return True, (img.format or "unknown").lower()
    except ValueError:
        return False, None
