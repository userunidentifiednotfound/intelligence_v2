from __future__ import annotations

import asyncio
from typing import Any

import httpx
from bs4 import BeautifulSoup

from ..config import get_settings
from ..models import ApiIntegration
from .http_safe import USER_AGENT

_BLOCK_MARKERS = (
    "captcha",
    "verify you are human",
    "verifying your browser",
    "making sure you're not a bot",
    "security check",
    "too many requests",
    "access denied",
)


class SearxngError(RuntimeError):
    pass


def normalize_base_url(value: str | None) -> str | None:
    base = (value or "").strip().rstrip("/")
    if not base:
        return None
    if not base.startswith(("http://", "https://")):
        raise SearxngError("SearXNG base URL must start with http:// or https://.")
    return base


async def get_config(session=None) -> tuple[str | None, bool]:
    """Return (base_url, enabled). The saved integration setting wins over the environment variable."""
    integration = await session.get(ApiIntegration, "searxng") if session is not None else None
    enabled = True if integration is None else bool(integration.is_enabled)
    saved = normalize_base_url((integration.config or {}).get("base_url")) if integration else None
    env = normalize_base_url(get_settings().searxng_url)
    return saved or env, enabled


async def resolve_base_url(session=None) -> str | None:
    base, enabled = await get_config(session)
    return base if enabled else None


def _clean(value: object, limit: int = 400) -> str:
    return " ".join(str(value or "").split())[:limit]


def _http_url(value: object, limit: int = 900) -> str:
    url = str(value or "").strip()[:limit]
    if not url.startswith(("http://", "https://")):
        return ""
    return url


def _normalize_result(item: dict[str, Any]) -> dict[str, Any] | None:
    url = _http_url(item.get("url"))
    if not url:
        return None
    engines = item.get("engines") if isinstance(item.get("engines"), list) else []
    engine = _clean(item.get("engine") or (engines[0] if engines else "") or item.get("source"), 80)
    return {
        "url": url,
        "title": _clean(item.get("title"), 300),
        "content": _clean(item.get("content"), 600),
        "engine": engine,
        "source": _clean(item.get("source"), 120),
        "img_src": _http_url(item.get("img_src")),
        "thumbnail_src": _http_url(item.get("thumbnail_src") or item.get("thumbnail")),
        "published": item.get("publishedDate"),
        "category": _clean(item.get("category"), 40),
    }


def _parse_html(html: str, limit: int) -> list[dict[str, Any]]:
    soup = BeautifulSoup(html, "html.parser")
    items: list[dict[str, Any]] = []
    articles = soup.select("article.result") or soup.select("div.result")
    for article in articles:
        link = article.select_one("a.url_header") or article.select_one("h3 a") or article.select_one("a[href]")
        if link is None:
            continue
        href = str(link.get("href") or "").strip()
        if href.startswith("//"):
            href = "https:" + href
        if not href.startswith(("http://", "https://")):
            continue
        title_el = article.select_one("h3") or link
        content_el = article.select_one("p.content") or article.select_one(".content")
        img_el = article.select_one("img")
        engine_el = article.select_one(".engines") or article.select_one(".engine")
        items.append(
            {
                "url": href[:900],
                "title": _clean(title_el.get_text(" ", strip=True), 300),
                "content": _clean(content_el.get_text(" ", strip=True), 600) if content_el else "",
                "engine": _clean(engine_el.get_text(" ", strip=True), 80) if engine_el else "",
                "source": "",
                "img_src": _http_url(img_el.get("src") if img_el else ""),
                "thumbnail_src": _http_url(img_el.get("src") if img_el else ""),
                "published": None,
                "category": "",
            }
        )
        if len(items) >= limit:
            break
    if not items:
        low = html[:20_000].lower()
        if any(marker in low for marker in _BLOCK_MARKERS):
            raise SearxngError("SearXNG returned a bot-check or rate-limit page instead of results.")
    return items[:limit]


async def search(
    base_url: str,
    query: str,
    *,
    categories: str | None = None,
    engines: str | None = None,
    limit: int = 20,
    timeout: float = 20.0,
) -> dict[str, Any]:
    base = normalize_base_url(base_url)
    if not base:
        raise SearxngError("SearXNG base URL is not configured.")
    params: dict[str, str] = {"q": query, "format": "json", "language": "en-US", "safesearch": "0"}
    if categories:
        params["categories"] = categories
    if engines:
        params["engines"] = engines
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/html;q=0.9"}
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=6.0), follow_redirects=True, headers=headers) as client:
            response = await client.get(base + "/search", params=params)
    except httpx.TimeoutException as exc:
        raise SearxngError("SearXNG request timed out.") from exc
    except httpx.HTTPError as exc:
        raise SearxngError(f"SearXNG connection failed: {exc.__class__.__name__}.") from exc
    if response.status_code in (429, 503):
        raise SearxngError(f"SearXNG returned HTTP {response.status_code}.")
    if response.status_code != 200:
        raise SearxngError(f"SearXNG returned HTTP {response.status_code}.")

    data: Any = None
    try:
        data = response.json()
    except ValueError:
        data = None
    if isinstance(data, dict):
        raw_results = data.get("results") if isinstance(data.get("results"), list) else []
        results = []
        for item in raw_results:
            if isinstance(item, dict):
                normalized = _normalize_result(item)
                if normalized:
                    results.append(normalized)
            if len(results) >= limit:
                break
        unresponsive = data.get("unresponsive_engines") if isinstance(data.get("unresponsive_engines"), list) else []
        unresponsive_pairs = [" ".join(str(x) for x in entry) if isinstance(entry, (list, tuple)) else str(entry) for entry in unresponsive]
        return {
            "format": "json",
            "query": query,
            "categories": categories or "",
            "results": results,
            "unresponsive_engines": unresponsive_pairs[:20],
        }
    if not response.text.strip():
        raise SearxngError("SearXNG returned an empty response.")
    results = _parse_html(response.text[:2_000_000], limit)
    return {
        "format": "html",
        "query": query,
        "categories": categories or "",
        "results": results,
        "unresponsive_engines": [],
    }


async def search_images(base_url: str, query: str, *, limit: int = 30, timeout: float = 20.0) -> dict[str, Any]:
    return await search(base_url, query, categories="images", limit=limit, timeout=timeout)


async def search_many(
    base_url: str,
    queries: list[dict[str, Any]],
    *,
    concurrency: int = 4,
    timeout: float = 20.0,
    delay_seconds: float = 0.0,
) -> dict[str, Any]:
    """Run multiple queries with bounded concurrency and optional pacing between requests."""
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def one(entry: dict[str, Any]) -> dict[str, Any]:
        query = str(entry.get("query") or "").strip()
        categories = entry.get("categories")
        async with semaphore:
            if delay_seconds > 0:
                await asyncio.sleep(delay_seconds)
            try:
                result = await search(base_url, query, categories=categories, limit=int(entry.get("limit") or 20), timeout=timeout)
                return {**result, "ok": True, "error": None, **{k: v for k, v in entry.items() if k not in ("query", "categories", "limit")}}
            except SearxngError as exc:
                return {
                    "format": "",
                    "query": query,
                    "categories": categories or "",
                    "results": [],
                    "unresponsive_engines": [],
                    "ok": False,
                    "error": str(exc),
                    **{k: v for k, v in entry.items() if k not in ("query", "categories", "limit")},
                }

    results = await asyncio.gather(*(one(entry) for entry in queries if str(entry.get("query") or "").strip()))
    return {
        "queries": list(results),
        "ok_count": sum(1 for r in results if r["ok"]),
        "error_count": sum(1 for r in results if not r["ok"]),
    }
