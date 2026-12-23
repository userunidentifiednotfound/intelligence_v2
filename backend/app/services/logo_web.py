from __future__ import annotations

import html as html_lib
import json
import re
from urllib.parse import quote_plus

from .http_safe import FetchError, UnsafeTargetError, safe_request

SURFACE_SEARCH_SOURCES = ("Bing Images", "DuckDuckGo Images")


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
