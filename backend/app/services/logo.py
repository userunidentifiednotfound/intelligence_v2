from __future__ import annotations

import io
import math

import numpy as np
from PIL import Image, UnidentifiedImageError

ALLOWED_LOGO_TYPES = {"image/png": "PNG", "image/jpeg": "JPEG", "image/jpg": "JPEG", "image/webp": "WEBP"}
MAX_IMAGE_PIXELS = 30_000_000

# Precompute the 8 low-frequency DCT-II basis vectors for a 32-point signal.
_N = 32
_K = 8
_C = np.zeros((_K, _N), dtype=np.float64)
for _k in range(_K):
    for _n in range(_N):
        _C[_k, _n] = math.cos(math.pi * (2 * _n + 1) * _k / (2 * _N))
    _C[_k, :] *= math.sqrt(2.0 / _N)
_C[0, :] *= 1.0 / math.sqrt(2.0)


def _load_image(image_bytes: bytes, max_pixels: int = MAX_IMAGE_PIXELS) -> Image.Image:
    if len(image_bytes) > 8_000_000:
        raise ValueError("Image is too large.")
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
        img = _load_image(data)
        return True, (img.format or "unknown").lower()
    except ValueError:
        return False, None
