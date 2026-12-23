from __future__ import annotations

import html as html_lib
import re
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup
from sqlalchemy import select

from ...models import UrlAsset, WebService
from ..domain import is_subdomain_of
from ..evidence import save_evidence
from ..http_safe import FetchError, UnsafeTargetError, safe_request
from .base import CollectorContext, CollectorError, CollectorResult, add_finding, add_timeline, now, require_active, upsert

LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.IGNORECASE | re.DOTALL)
SITEMAP_RE = re.compile(r"(?im)^\s*sitemap:\s*(\S+)\s*$")
API_DOC_RE = re.compile(r"/(swagger|openapi|api-docs|redoc|docs/api)(/|$|\.)", re.IGNORECASE)


def _clean_url(url: str) -> str | None:
    try:
        p = urlsplit(url.strip())
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.hostname:
        return None
    if p.username or p.password:
        return None
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))


async def run(ctx: CollectorContext) -> CollectorResult:
    require_active(ctx, "URL and sitemap discovery")
    services = (await ctx.session.execute(select(WebService).where(WebService.company_id == ctx.company_id))).scalars().all()
    if not services:
        raise CollectorError("No web responses are available. Web probing must succeed before URL discovery.")

    host_base: dict[str, str] = {}
    for svc in services:
        base = f"https://{svc.hostname}" if svc.scheme == "https" else f"http://{svc.hostname}"
        if svc.hostname not in host_base or svc.scheme == "https":
            host_base[svc.hostname] = base
    if ctx.domain in host_base:
        hosts = [ctx.domain] + sorted(h for h in host_base if h != ctx.domain)
    else:
        hosts = sorted(host_base)
    hosts = hosts[:12]

    found: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    raw_evidence: dict[str, Any] = {"hosts": hosts, "robots": {}, "sitemaps": {}}

    def add(url: str, kind: str, source: str, status: int | None = None) -> None:
        clean = _clean_url(url)
        if not clean:
            return
        existing = found.get(clean)
        if existing is None:
            found[clean] = {"url": clean, "kind": kind, "source": source, "status_code": status}
        else:
            if existing["status_code"] is None and status is not None:
                existing["status_code"] = status

    async def fetch(url: str, max_bytes: int = 400_000):
        try:
            return await safe_request(url, timeout=10, max_bytes=max_bytes), None
        except (FetchError, UnsafeTargetError) as exc:
            return None, f"{url}: {exc.__class__.__name__}"
        except Exception as exc:
            return None, f"{url}: {exc.__class__.__name__}"

    for host in hosts:
        base = host_base.get(host) or f"https://{host}"
        origin = f"{urlsplit(base).scheme}://{urlsplit(base).netloc}"
        discovered_sitemaps: list[str] = []

        # robots.txt
        robots_resp, robots_err = await fetch(f"{origin}/robots.txt", 200_000)
        if robots_resp is not None and robots_resp.status_code == 200:
            text = robots_resp.text[:200_000]
            if "<html" not in text[:200].lower():
                add(f"{origin}/robots.txt", "robots", f"{origin}/robots.txt", robots_resp.status_code)
                raw_evidence["robots"][host] = text[:20_000]
                for m in SITEMAP_RE.finditer(text):
                    sm = m.group(1).strip()
                    if sm.startswith("/"):
                        sm = urljoin(f"{origin}/", sm)
                    if sm.startswith(("http://", "https://")):
                        discovered_sitemaps.append(sm)
        elif robots_err:
            errors.append(robots_err)
        for default_sm in (f"{origin}/sitemap.xml", f"{origin}/sitemap_index.xml"):
            if default_sm not in discovered_sitemaps:
                discovered_sitemaps.append(default_sm)

        sitemap_queue = discovered_sitemaps[:4]
        child_sitemaps: list[str] = []
        visited_sitemaps: set[str] = set()
        sitemap_count = 0
        while sitemap_queue and sitemap_count < 6:
            sm_url = sitemap_queue.pop(0)
            if sm_url in visited_sitemaps:
                continue
            visited_sitemaps.add(sm_url)
            sm_host = urlsplit(sm_url).hostname or ""
            if sm_host and not is_subdomain_of(sm_host, ctx.domain):
                continue
            resp, err = await fetch(sm_url, 500_000)
            sitemap_count += 1
            if resp is None:
                if err:
                    errors.append(err)
                continue
            if resp.status_code != 200:
                continue
            body = resp.text[:500_000]
            if "<html" in body[:300].lower() and "<loc" not in body[:1000].lower():
                continue
            locs = [html_lib.unescape(m.group(1).strip()) for m in LOC_RE.finditer(body)]
            if not locs:
                continue
            add(sm_url, "sitemap", f"robots.txt/sitemap probe on {host}", resp.status_code)
            raw_evidence["sitemaps"][sm_url] = locs[:200]
            is_index = "<sitemapindex" in body[:2000].lower()
            if is_index:
                for loc in locs[:10]:
                    if loc not in visited_sitemaps and len(child_sitemaps) < 4:
                        child_sitemaps.append(loc)
            else:
                for loc in locs[:500]:
                    target = _clean_url(loc)
                    if not target:
                        continue
                    t_host = urlsplit(target).hostname or ""
                    if is_subdomain_of(t_host, ctx.domain):
                        add(target, "page", f"sitemap: {sm_url}")
                        if API_DOC_RE.search(urlsplit(target).path):
                            add(target, "api_doc", f"sitemap: {sm_url}")
                    else:
                        add(target, "external", f"sitemap: {sm_url}")
        if child_sitemaps:
            sitemap_queue.extend(child_sitemaps)
            while sitemap_queue and sitemap_count < 8:
                sm_url = sitemap_queue.pop(0)
                if sm_url in visited_sitemaps:
                    continue
                visited_sitemaps.add(sm_url)
                resp, _ = await fetch(sm_url, 500_000)
                sitemap_count += 1
                if resp is None or resp.status_code != 200:
                    continue
                locs = [html_lib.unescape(m.group(1).strip()) for m in LOC_RE.finditer(resp.text[:500_000])]
                if not locs:
                    continue
                add(sm_url, "sitemap", f"child sitemap of {host}", resp.status_code)
                raw_evidence["sitemaps"][sm_url] = locs[:200]
                for loc in locs[:500]:
                    target = _clean_url(loc)
                    if not target:
                        continue
                    t_host = urlsplit(target).hostname or ""
                    if is_subdomain_of(t_host, ctx.domain):
                        add(target, "page", f"sitemap: {sm_url}")
                        if API_DOC_RE.search(urlsplit(target).path):
                            add(target, "api_doc", f"sitemap: {sm_url}")
                    else:
                        add(target, "external", f"sitemap: {sm_url}")

        # Homepage links and script references only. No recursive crawling.
        home_resp, home_err = await fetch(f"{origin}/", 400_000)
        if home_resp is not None and home_resp.status_code < 400:
            add(f"{origin}/", "page", f"homepage of {host}", home_resp.status_code)
            try:
                soup = BeautifulSoup(home_resp.content[:500_000], "html.parser")
                links = 0
                for a in soup.find_all("a", href=True):
                    if links >= 150:
                        break
                    href = str(a["href"]).strip()
                    if href.startswith(("mailto:", "tel:", "javascript:", "#")):
                        continue
                    target = _clean_url(urljoin(home_resp.final_url, href))
                    if not target:
                        continue
                    t_host = urlsplit(target).hostname or ""
                    if is_subdomain_of(t_host, ctx.domain):
                        kind = "api_doc" if API_DOC_RE.search(urlsplit(target).path) else "page"
                        add(target, kind, f"homepage link on {host}")
                    else:
                        add(target, "external", f"homepage link on {host}")
                    links += 1
                scripts = 0
                for s in soup.find_all("script", src=True):
                    if scripts >= 100:
                        break
                    target = _clean_url(urljoin(home_resp.final_url, str(s["src"])))
                    if target:
                        t_host = urlsplit(target).hostname or ""
                        add(target, "script" if is_subdomain_of(t_host, ctx.domain) else "external_script", f"homepage script on {host}")
                        scripts += 1
                assets = 0
                for l in soup.find_all("link", href=True):
                    if assets >= 80:
                        break
                    target = _clean_url(urljoin(home_resp.final_url, str(l["href"])))
                    if target:
                        t_host = urlsplit(target).hostname or ""
                        add(target, "asset" if is_subdomain_of(t_host, ctx.domain) else "external_asset", f"homepage asset on {host}")
                        assets += 1
            except Exception as exc:
                errors.append(f"homepage parse on {host}: {exc.__class__.__name__}")
        elif home_err:
            errors.append(home_err)

    observed = now()
    counts: dict[str, int] = {}
    for item in found.values():
        host = urlsplit(item["url"]).hostname or ctx.domain
        kind = item["kind"]
        counts[kind] = counts.get(kind, 0) + 1
        await upsert(
            ctx.session,
            UrlAsset,
            {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "hostname": host,
                "url": item["url"][:4000],
                "kind": kind,
                "status_code": item["status_code"],
                "source": item["source"][:120],
                "first_seen": observed,
                "observed_at": observed,
            },
            ["company_id", "url"],
            ["investigation_id", "kind", "status_code", "source", "observed_at"],
        )

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="url_discovery",
        content={**raw_evidence, "urls": list(found.values())[:2000], "errors": errors},
        source="robots.txt, sitemap.xml, homepage links and script tags",
        discovery_method="bounded crawler (homepage + robots + sitemaps; no recursive crawling)",
        asset=ctx.domain,
    )
    summary = ", ".join(f"{v} {k}" for k, v in sorted(counts.items())) or "no URLs"
    await add_finding(
        ctx,
        collector="urls",
        category="web_surface",
        title=f"{len(found)} URL reference(s) discovered",
        description=f"Discovered from robots.txt, sitemaps, homepage links, scripts and assets: {summary}. External references were recorded but not fetched."
        + (f" {len(errors)} fetch error(s) occurred." if errors else ""),
        severity="info",
        confidence=0.85,
        asset=ctx.domain,
        source="robots.txt, sitemap.xml, homepage markup",
        discovery_method="bounded crawler respecting scope",
        evidence_id=evidence.id,
        details={"counts": counts, "total": len(found), "errors": errors[:20], "hosts": hosts},
    )
    add_timeline(ctx, "collector_completed", f"URL collector stored {len(found)} URL reference(s).")
    return CollectorResult(
        records=len(found),
        partial=bool(errors and found),
        error=("Some fetches failed: " + "; ".join(errors[:3])) if errors and found else None,
        source_meta={"hosts": hosts, "counts": counts, "total": len(found), "errors": errors[:20]},
    )
