from __future__ import annotations

import html as html_lib
import json
import re
from urllib.parse import quote_plus, urljoin, urlsplit

from bs4 import BeautifulSoup

from .http_safe import FetchError, UnsafeTargetError, safe_request

SURFACE_SEARCH_SOURCES = ("Bing Images", "DuckDuckGo Images")
LOGO_ASSET_FETCH_LIMIT = 4
LOGO_ASSET_MAX_BYTES = 2_000_000
_IMAGE_URL_RE = re.compile(
    r'(?:https?:)?//[^\s"\'`<>()\\]+?\.(?:png|jpe?g|webp|svg|ico)(?:\?[^\s"\'`<>()\\]*)?'
    r'|(?<![\w/])/[A-Za-z0-9_\-./]+?\.(?:png|jpe?g|webp|svg|ico)(?:\?[^\s"\'`<>()\\]*)?',
    re.I,
)


def _clean(value: object, limit: int = 400) -> str:
    return str(value or "").strip()[:limit]


def _dedupe_urls(items: list[dict]) -> list[dict]:
    seen: set[str] = set()
    out: list[dict] = []
    for item in items:
        url = _clean(item.get("image_url"), 900)
        if not url.startswith(("http://", "https://")) or url in seen:
            continue
        seen.add(url)
        out.append({**item, "image_url": url})
    return out


def parse_bing_images(html: str, query: str, limit: int = 40) -> list[dict]:
    items: list[dict] = []
    for raw in re.findall(r'\sm="([^"]+)"', html):
        try:
            data = json.loads(html_lib.unescape(raw))
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        murl = _clean(data.get("murl"), 900)
        purl = _clean(data.get("purl"), 900) or murl
        if not murl.startswith(("http://", "https://")):
            continue
        items.append({
            "image_url": murl,
            "source_url": purl,
            "page_title": _clean(data.get("t"), 300),
            "source": "Bing Images",
            "query": query,
        })
    return _dedupe_urls(items)[:limit]


async def _bing_images(query: str, limit: int = 40) -> list[dict]:
    url = f"https://www.bing.com/images/search?q={quote_plus(query)}&form=HDRSC2&first=1"
    try:
        page = await safe_request(url, timeout=15, max_bytes=700_000)
    except (FetchError, UnsafeTargetError):
        return []
    if page.status_code != 200:
        return []
    return parse_bing_images(page.content.decode("utf-8", "ignore"), query, limit)


async def _duckduckgo_images(query: str, limit: int = 40) -> list[dict]:
    try:
        page = await safe_request(
            f"https://duckduckgo.com/?q={quote_plus(query)}&iax=images&ia=images",
            timeout=15,
            max_bytes=400_000,
        )
        if page.status_code != 200:
            return []
        html = page.content.decode("utf-8", "ignore")
        match = re.search(r'vqd="([^"]+)"', html)
        if not match:
            return []
        token = match.group(1)
        resp = await safe_request(
            f"https://duckduckgo.com/i.js?l=us-en&o=json&q={quote_plus(query)}&vqd={quote_plus(token)}&f=,,,&p=1",
            timeout=15,
            max_bytes=800_000,
            headers={"Referer": "https://duckduckgo.com/", "Accept": "application/json"},
        )
        if resp.status_code != 200:
            return []
        data = json.loads(resp.content.decode("utf-8", "ignore"))
    except (FetchError, UnsafeTargetError, json.JSONDecodeError, ValueError):
        return []
    items: list[dict] = []
    for entry in (data.get("results") or [])[: limit * 2]:
        if not isinstance(entry, dict):
            continue
        image = _clean(entry.get("image"), 900)
        if not image.startswith(("http://", "https://")):
            continue
        items.append({
            "image_url": image,
            "source_url": _clean(entry.get("url"), 900) or image,
            "page_title": _clean(entry.get("title"), 300),
            "source": "DuckDuckGo Images",
            "query": query,
        })
    return _dedupe_urls(items)[:limit]


async def search_surface_web_images(queries: list[str], limit_per_query: int = 35, searxng_base_url: str | None = None) -> tuple[list[dict], list[str]]:
    """Discover public image URLs with brand/logo queries using SearXNG when configured, else Bing/DuckDuckGo Images."""
    collected: list[dict] = []
    errors: list[str] = []
    seen_queries: set[str] = set()
    for query in queries:
        q = query.strip()
        if not q or q.lower() in seen_queries:
            continue
        seen_queries.add(q.lower())
        results: list[dict] = []
        used_searxng = False
        if searxng_base_url:
            from .searxng import SearxngError, search_images

            try:
                found = await search_images(searxng_base_url, q, limit=limit_per_query, timeout=20.0)
                used_searxng = True
                for item in found.get("results") or []:
                    image_url = _clean(item.get("img_src") or item.get("thumbnail_src"), 900)
                    if not image_url.startswith(("http://", "https://")):
                        continue
                    results.append(
                        {
                            "image_url": image_url,
                            "source_url": _clean(item.get("url"), 900) or image_url,
                            "page_title": _clean(item.get("title"), 300),
                            "source": "SearXNG image search",
                            "query": q,
                            "engine": _clean(item.get("engine"), 80),
                        }
                    )
                results = _dedupe_urls(results)[:limit_per_query]
            except SearxngError as exc:
                errors.append(f"SearXNG image search: {exc}")
        if not used_searxng:
            results = await _bing_images(q, limit_per_query)
            if not results:
                results = await _duckduckgo_images(q, limit_per_query)
            if not results:
                errors.append(f"{q}: no public image results returned")
        collected.extend(results)
    return _dedupe_urls(collected)[:120], errors


def _asset_url(raw: str, base_url: str) -> str | None:
    raw = raw.strip().strip('"\'`')
    if not raw or raw.startswith(("data:", "blob:", "javascript:")):
        return None
    if raw.startswith("//"):
        raw = "https:" + raw
    try:
        u = urljoin(base_url, raw)
        p = urlsplit(u)
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return None
    return u.split("#")[0][:900]


def is_html_document(content: bytes) -> bool:
    """True when a response body is an HTML page, e.g. a single-page app shell sent for a missing file."""
    head = (content or b"")[:600].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html", b"<?xml"))


_BUILT_ASSET_RE = re.compile(r"-[a-z0-9_]{6,12}\.(?:png|jpe?g|webp|svg|ico)$")


def _asset_rank(url: str, brand_tokens: list[str]) -> tuple[float, str]:
    path = urlsplit(url).path.lower()
    name = path.rsplit("/", 1)[-1]
    score = 0.0
    if _BUILT_ASSET_RE.search(name):
        # Build-hashed file names are the real deployed files; un-hashed names are dev source paths.
        score -= 2.5
    if path.startswith(("/src/", "/node_modules/")):
        score += 4.0
    if any(tok and tok.lower() in name for tok in brand_tokens):
        score -= 6
    if "cropped" in name:
        score -= 1
    if "thumbnail" in name or name.startswith("thumb"):
        score += 3
    if re.match(r"^logo\d*[._-]", name):
        score += 1.5
    if name.endswith(".ico"):
        score += 2
    score += min(len(name), 90) / 60.0
    return score, url


def extract_logo_urls(text: str, base_url: str, brand_tokens: list[str] | None = None, limit: int = 12) -> list[str]:
    """Extract logo image URLs from page HTML, JS bundles or CSS. Handles protocol-relative URLs."""
    text = (text or "").replace("\\/", "/")
    tokens = [t.strip() for t in (brand_tokens or []) if t and len(t.strip()) >= 3]
    found: list[str] = []
    seen: set[str] = set()
    for match in _IMAGE_URL_RE.finditer(text):
        raw = match.group(0)
        try:
            path = urlsplit(raw).path.lower()
        except ValueError:
            continue
        if "logo" not in path.rsplit("/", 1)[-1]:
            continue
        u = _asset_url(raw, base_url)
        if not u or u in seen:
            continue
        seen.add(u)
        found.append(u)
    return sorted(found, key=lambda u: _asset_rank(u, tokens))[:limit]


async def discover_logo_urls_from_page(page_html: bytes | str, page_url: str, brand_tokens: list[str] | None = None, limit: int = 12) -> list[str]:
    """Find logo image URLs in the page HTML and its same-origin JS/CSS bundles (single-page sites)."""
    html_text = page_html.decode("utf-8", "ignore") if isinstance(page_html, (bytes, bytearray)) else str(page_html or "")
    found: list[str] = []
    seen: set[str] = set()

    def add(urls: list[str]) -> None:
        for u in urls:
            if u not in seen:
                seen.add(u)
                found.append(u)

    add(extract_logo_urls(html_text, page_url, brand_tokens, limit=limit))
    asset_urls: list[str] = []
    try:
        page_host = (urlsplit(page_url).hostname or "").lower().removeprefix("www.")
        soup = BeautifulSoup(html_text[:500_000], "html.parser")
        for tag in soup.find_all("script", src=True):
            u = _asset_url(str(tag.get("src") or ""), page_url)
            if u and (urlsplit(u).hostname or "").lower().removeprefix("www.") == page_host and u not in asset_urls:
                asset_urls.append(u)
        for tag in soup.find_all("link", href=True):
            rel = tag.get("rel") or []
            rels = rel if isinstance(rel, list) else [rel]
            if not any(str(r).lower() == "stylesheet" for r in rels):
                continue
            u = _asset_url(str(tag.get("href") or ""), page_url)
            if u and (urlsplit(u).hostname or "").lower().removeprefix("www.") == page_host and u not in asset_urls:
                asset_urls.append(u)
    except Exception:
        asset_urls = []
    for asset_url in asset_urls[:LOGO_ASSET_FETCH_LIMIT]:
        try:
            res = await safe_request(asset_url, timeout=12, max_bytes=LOGO_ASSET_MAX_BYTES)
        except (FetchError, UnsafeTargetError):
            continue
        except Exception:
            continue
        if res.status_code != 200 or not res.content:
            continue
        add(extract_logo_urls(res.content.decode("utf-8", "ignore"), asset_url, brand_tokens, limit=limit))
    tokens = [t.strip() for t in (brand_tokens or []) if t and len(t.strip()) >= 3]
    return sorted(found, key=lambda u: _asset_rank(u, tokens))[:limit]


def build_logo_queries(company_name: str, primary_domain: str, aliases: list[str]) -> list[str]:
    label = (primary_domain or "").split(".")[0].replace("-", " ").strip()
    terms: list[str] = []
    for value in [company_name, label, *aliases]:
        term = " ".join(str(value or "").split())
        if term and term.lower() not in {t.lower() for t in terms}:
            terms.append(term)
    queries: list[str] = []
    for term in terms[:4]:
        q = f"{term} logo"
        if q.lower() not in {x.lower() for x in queries}:
            queries.append(q)
    return queries
