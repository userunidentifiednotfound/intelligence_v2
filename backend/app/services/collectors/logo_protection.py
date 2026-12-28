from __future__ import annotations

import asyncio
import hashlib
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
from sqlalchemy import select

from ...models import (
    BrandAlias,
    BrandLogo,
    BrandProfile,
    ImpersonationCandidate,
    LogoMatch,
    ThreatEvent,
    UrlAsset,
)
from ..domain import get_site_label
from ..evidence import save_evidence, write_artifact
from ..http_safe import FetchError, UnsafeTargetError, safe_request
from ..logo import (
    ALLOWED_LOGO_TYPES,
    SVG_CONTENT_TYPES,
    compute_phash,
    filename_for_content_type,
    hash_similarity,
    is_image_bytes,
    normalize_logo_image,
)
from ..logo_web import discover_logo_urls_from_page
from ..searxng import get_config, search_many
from .base import (
    CollectorContext,
    CollectorResult,
    add_finding,
    add_timeline,
    now,
    upsert,
)

LOGO_SIMILARITY_THRESHOLD = 0.7
MAX_DISCOVERED_IMAGES = 80
MAX_HASH_SCANS = 80
MAX_CANDIDATE_PAGES = 6
MAX_CANDIDATE_PAGE_IMAGES = 8
MAX_OFFICIAL_LOGOS = 1


def _clean(value: object, limit: int = 400) -> str:
    return " ".join(str(value or "").split())[:limit]


def _clean_url(url: object) -> str | None:
    raw = str(url or "").strip()
    try:
        p = urlsplit(raw)
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return None
    return raw[:4000]


def _host(url: str | None) -> str:
    if not url:
        return ""
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _host_matches(host: str, domain: str) -> bool:
    h = (host or "").lower().removeprefix("www.")
    d = (domain or "").lower().removeprefix("www.")
    return bool(h and d and (h == d or h.endswith("." + d)))


def _absolute_image(base_url: str, src: str) -> str | None:
    src = (src or "").strip()
    if not src or src.startswith(("data:", "javascript:", "blob:")):
        return None
    try:
        u = urljoin(base_url, src)
        p = urlsplit(u)
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return None
    return u.split("#")[0][:4000]


def _content_type(headers: dict[str, str], fmt: str | None) -> str | None:
    ctype = (headers.get("content-type") or "").split(";")[0].strip().lower()
    if ctype and ctype.startswith("image/") and ctype not in SVG_CONTENT_TYPES:
        return ctype
    return {
        "png": "image/png",
        "jpeg": "image/jpeg",
        "webp": "image/webp",
        "gif": "image/gif",
        "bmp": "image/bmp",
    }.get(fmt or "")


async def _download_image(
    url: str,
    *,
    official_only: bool = False,
    errors: list[str] | None = None,
) -> dict[str, Any] | None:
    try:
        resp = await safe_request(url, timeout=10, max_bytes=2_000_000)
    except (FetchError, UnsafeTargetError) as exc:
        if errors is not None:
            errors.append(f"{_host(url) or 'image'}: {exc.__class__.__name__}")
        return None
    except Exception as exc:
        if errors is not None:
            errors.append(f"{_host(url) or 'image'}: {exc.__class__.__name__}")
        return None
    if resp.status_code != 200 or len(resp.content) < 32:
        return None
    ok, fmt = is_image_bytes(resp.content)
    if not ok:
        return None
    declared = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    raw = resp.content
    if fmt == "svg" or declared in SVG_CONTENT_TYPES:
        # Favicons and many modern logos are SVG; store a browser-safe raster copy.
        try:
            raw, converted = normalize_logo_image(raw, declared or "image/svg+xml")
        except ValueError:
            return None
        ctype = _content_type({"content-type": converted}, None)
        fmt = {"image/png": "png", "image/jpeg": "jpeg", "image/webp": "webp"}.get(ctype or "", "png")
    else:
        ctype = _content_type(resp.headers, fmt)
    if not ctype:
        return None
    if official_only and ctype not in ALLOWED_LOGO_TYPES:
        return None
    try:
        phash, width, height = compute_phash(raw)
    except ValueError:
        return None
    return {
        "content": raw,
        "content_type": ctype,
        "format": fmt,
        "phash": phash,
        "width": width,
        "height": height,
    }


async def _discover_logo_urls(domain: str, errors: list[str], brand_terms: list[str] | None = None) -> list[str]:
    """Find likely official logo image URLs on the company website."""
    brand_tokens: set[str] = set()
    for term in [domain.split(".")[0], *(brand_terms or [])]:
        low = _clean(term, 120).lower()
        if len(low) >= 3:
            brand_tokens.add(low)
        for part in re.split(r"[^a-z0-9]+", low):
            if len(part) >= 4:
                brand_tokens.add(part)
    candidates: list[str] = []
    page = None
    base = f"https://{domain}"
    for scheme in ("https", "http"):
        try:
            page = await safe_request(f"{scheme}://{domain}/", timeout=12, max_bytes=500_000)
            base = page.final_url or f"{scheme}://{domain}/"
            break
        except (FetchError, UnsafeTargetError) as exc:
            errors.append(f"official website logo fetch: {exc.__class__.__name__}")
        except Exception as exc:
            errors.append(f"official website logo fetch: {exc.__class__.__name__}")
    brand_logos: list[str] = []
    bundle_logos: list[str] = []
    generic_logos: list[str] = []
    other_named_logos: list[str] = []
    meta_imgs: list[str] = []
    icon_imgs: list[str] = []
    if page is not None and page.status_code == 200:
        soup = BeautifulSoup(page.content[:500_000], "html.parser")
        bundle_logos = await discover_logo_urls_from_page(
            page.content[:500_000], base, [domain.split(".")[0], *(brand_terms or [])], limit=10
        )
        for img in soup.find_all("img"):
            alt = (img.get("alt") or "").lower()
            src = str(img.get("src") or img.get("data-src") or "")
            cls = " ".join(img.get("class") or []).lower()
            ident = (img.get("id") or "").lower()
            u = _absolute_image(base, src)
            if not u:
                continue
            marker = " ".join([alt, src.lower(), cls, ident])
            alt_clean = alt.strip()
            alt_has_logo = "logo" in alt_clean and len(alt_clean) <= 60
            src_has_logo = "logo" in src.lower()
            class_has_logo = "logo" in cls or "logo" in ident
            if not (alt_has_logo or src_has_logo or class_has_logo):
                continue
            brand_hit = any(token in marker for token in brand_tokens if token)
            alt_stem = re.sub(r"logo", "", alt_clean).strip(" -_|:")
            generic_alt = alt_stem in ("", "company", "official", "brand", "site", "our", "the")
            if brand_hit and (alt_has_logo or src_has_logo):
                target = brand_logos
            elif alt_has_logo and not generic_alt:
                # "<other name> logo" is usually a partner or customer logo in navigation or a footer.
                target = other_named_logos
            else:
                target = generic_logos
            if u not in target and u not in brand_logos and u not in generic_logos and u not in other_named_logos:
                target.append(u)
        for prop in ("og:image", "og:image:url", "twitter:image", "twitter:image:src"):
            for meta in soup.find_all("meta", property=prop) + soup.find_all("meta", attrs={"name": prop}):
                u = _absolute_image(base, str(meta.get("content") or ""))
                if u and u not in meta_imgs:
                    meta_imgs.append(u)
        for rel in ("apple-touch-icon", "apple-touch-icon-precomposed", "icon", "shortcut icon"):
            for tag in soup.find_all("link", rel=lambda v: v and rel in (v if isinstance(v, list) else [v])):
                u = _absolute_image(base, str(tag.get("href") or ""))
                if u and u not in icon_imgs:
                    icon_imgs.append(u)
    for u in (*brand_logos, *bundle_logos, *generic_logos, *icon_imgs, *meta_imgs, *other_named_logos):
        if u not in candidates:
            candidates.append(u)
    for path in ("/favicon.ico", "/favicon.svg", "/apple-touch-icon.png", "/logo.png", "/logo.svg", "/images/logo.png"):
        u = f"https://{domain}{path}"
        if u not in candidates:
            candidates.append(u)
    return candidates[:16]


async def _store_official_logo(
    ctx: CollectorContext,
    url: str,
    observed,
    errors: list[str],
    *,
    discovery_method: str,
) -> tuple[BrandLogo | None, bool]:
    existing = (await ctx.session.execute(select(BrandLogo).where(BrandLogo.company_id == ctx.company_id))).scalars().all()
    image = await _download_image(url, official_only=True, errors=errors)
    if image is None:
        return None, False
    sha = hashlib.sha256(image["content"]).hexdigest()
    for logo in existing:
        if logo.sha256 == sha:
            return logo, False
    sha, uri = write_artifact(image["content"])
    filename = filename_for_content_type(urlsplit(url).path.rsplit("/", 1)[-1] or "logo", image["content_type"])
    logo = BrandLogo(
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        filename=filename,
        content_type=image["content_type"],
        sha256=sha,
        phash=image["phash"],
        width=image["width"],
        height=image["height"],
        storage_uri=uri,
        uploaded_by=None,
    )
    ctx.session.add(logo)
    await ctx.session.flush()
    await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="brand_logo_original",
        content=image["content"],
        content_type=image["content_type"],
        source=f"official logo: {url}",
        discovery_method=discovery_method,
        asset=ctx.domain,
        meta={"url": url, "phash": image["phash"], "sha256": sha, "auto_discovered": True},
    )
    return logo, True


async def _ensure_official_logos(
    ctx: CollectorContext,
    base_url: str | None,
    enabled: bool,
    observed,
    aliases: list[str],
    errors: list[str],
) -> tuple[list[BrandLogo], int]:
    logos = list((await ctx.session.execute(select(BrandLogo).where(BrandLogo.company_id == ctx.company_id).order_by(BrandLogo.created_at.desc()))).scalars().all())
    if logos:
        return logos, 0
    added = 0
    for url in await _discover_logo_urls(ctx.domain, errors, [ctx.company_name, *aliases]):
        logo, new = await _store_official_logo(
            ctx,
            url,
            observed,
            errors,
            discovery_method="automatic official logo discovery from company website",
        )
        if logo is not None and new:
            logos.append(logo)
            added += 1
        if added >= MAX_OFFICIAL_LOGOS:
            break
    if logos or not (base_url and enabled):
        return logos, added

    # Fallback: use an image search result that points back to the official host.
    label = (get_site_label(ctx.domain) or ctx.domain.split(".")[0]).replace("-", " ").strip()
    terms: list[str] = []
    for value in [ctx.company_name, label, *aliases]:
        term = _clean(value, 200)
        if len(term) >= 3 and term.lower() not in {t.lower() for t in terms}:
            terms.append(term)
    queries = [{"query": f"{term} logo", "limit": 20} for term in terms[:2]]
    if not queries:
        return logos, added
    batch = await search_many(base_url, queries, concurrency=1, timeout=18.0, delay_seconds=0.4)
    for entry in batch["queries"]:
        if not entry.get("ok"):
            continue
        for res in entry.get("results") or []:
            page_url = _clean_url(res.get("url"))
            image_url = _clean_url(res.get("img_src")) or _clean_url(res.get("thumbnail_src"))
            if not image_url:
                continue
            page_host = _host(page_url)
            image_host = _host(image_url)
            if not (_host_matches(page_host, ctx.domain) or _host_matches(image_host, ctx.domain)):
                continue
            logo, new = await _store_official_logo(
                ctx,
                image_url,
                observed,
                errors,
                discovery_method="automatic official logo discovery from public image search",
            )
            if logo is not None and new:
                logos.append(logo)
                added += 1
            if added >= MAX_OFFICIAL_LOGOS:
                break
        if added >= MAX_OFFICIAL_LOGOS:
            break
    return logos, added


async def _scan_candidate_pages(
    candidates: list[ImpersonationCandidate],
    discovered: dict[str, dict[str, Any]],
    errors: list[str],
) -> None:
    for cand in candidates[:MAX_CANDIDATE_PAGES]:
        page_url = cand.page_url or f"https://{cand.candidate_domain}/"
        page = None
        for url in dict.fromkeys([page_url, f"https://{cand.candidate_domain}/", f"http://{cand.candidate_domain}/"]):
            try:
                page = await safe_request(url, timeout=9, max_bytes=400_000)
                if page.status_code == 200:
                    break
            except (FetchError, UnsafeTargetError):
                page = None
            except Exception:
                page = None
        if page is None or page.status_code != 200:
            continue
        soup = BeautifulSoup(page.content[:400_000], "html.parser")
        logo_urls: list[str] = []
        other_urls: list[str] = []
        for tag in soup.find_all("img"):
            src = str(tag.get("src") or tag.get("data-src") or "")
            absu = _absolute_image(page.final_url, src)
            if not absu:
                continue
            marker = " ".join(
                [src.lower(), str(tag.get("alt") or "").lower(), " ".join(tag.get("class") or []).lower(), str(tag.get("id") or "").lower()]
            )
            target = logo_urls if "logo" in marker else other_urls
            if absu not in target and absu not in logo_urls:
                target.append(absu)
        for prop in ("og:image", "twitter:image", "twitter:image:src"):
            for meta in soup.find_all("meta", property=prop) + soup.find_all("meta", attrs={"name": prop}):
                absu = _absolute_image(page.final_url, str(meta.get("content") or ""))
                if absu and absu not in logo_urls and absu not in other_urls:
                    other_urls.append(absu)
        urls = logo_urls + other_urls
        for img_url in urls[:MAX_CANDIDATE_PAGE_IMAGES]:
            record = {
                "image_url": img_url,
                "source_page_url": page.final_url,
                "page_host": _host(page.final_url),
                "image_host": _host(img_url),
                "title": _clean(cand.title, 300),
                "engine": "direct page scan",
                "query": f"site:{cand.candidate_domain}",
                "reference_type": "lookalike_domain",
                "candidate_domain": cand.candidate_domain.lower(),
                "candidate_state": cand.state,
            }
            prev = discovered.get(img_url)
            if prev is None or prev.get("reference_type") != "lookalike_domain":
                discovered[img_url] = record


async def run(ctx: CollectorContext) -> CollectorResult:
    observed = now()
    base_url, enabled = await get_config(ctx.session)
    errors: list[str] = []
    unresponsive: set[str] = set()

    aliases = [a.alias for a in (await ctx.session.execute(select(BrandAlias).where(BrandAlias.company_id == ctx.company_id))).scalars().all()]
    profile = (await ctx.session.execute(select(BrandProfile).where(BrandProfile.company_id == ctx.company_id))).scalar_one_or_none()
    if profile and profile.brand_names:
        aliases.extend(profile.brand_names)
    official_hosts = {ctx.domain.lower().removeprefix("www.")}
    if profile:
        for raw in profile.authorized_urls or []:
            host = _host(_clean_url(raw if "://" in str(raw) else f"https://{raw}"))
            if host:
                official_hosts.add(host.removeprefix("www."))

    logos, added_logos = await _ensure_official_logos(ctx, base_url, enabled, observed, aliases, errors)

    candidate_rows = (
        await ctx.session.execute(
            select(ImpersonationCandidate)
            .where(ImpersonationCandidate.company_id == ctx.company_id, ImpersonationCandidate.state != "Rejected")
            .order_by(ImpersonationCandidate.similarity_score.desc())
            .limit(20)
        )
    ).scalars().all()
    candidate_rows = sorted(candidate_rows, key=lambda c: (0 if c.state == "Corroborated" else 1, 0 if (c.dns or {}).get("a") else 1, -(c.similarity_score or 0)))
    candidates = candidate_rows[:MAX_CANDIDATE_PAGES]
    candidate_by_domain = {c.candidate_domain.lower(): c for c in candidates}

    label = (get_site_label(ctx.domain) or ctx.domain.split(".")[0]).replace("-", " ").strip()
    brand_terms: list[str] = []
    for value in [ctx.company_name, label, *aliases]:
        term = _clean(value, 200)
        if len(term) >= 3 and term.lower() not in {t.lower() for t in brand_terms}:
            brand_terms.append(term)

    queries: list[dict[str, Any]] = []
    if brand_terms:
        term = brand_terms[0]
        queries.append({"query": f"{term} logo", "kind": "brand_image", "limit": 30})
        queries.append({"query": f"{term} fake logo", "kind": "fake_logo", "limit": 20})
    for cand in candidates[:3]:
        queries.append({"query": f"site:{cand.candidate_domain}", "kind": "candidate_image", "limit": 20, "candidate_domain": cand.candidate_domain.lower(), "candidate_state": cand.state})

    discovered: dict[str, dict[str, Any]] = {}
    queries_run = 0
    if queries and base_url and enabled:
        batch = await search_many(base_url, queries, concurrency=1, timeout=18.0, delay_seconds=0.4)
        for entry in batch["queries"]:
            queries_run += 1
            if not entry.get("ok"):
                errors.append(f"{entry.get('query')}: {entry.get('error')}")
                continue
            for item in entry.get("unresponsive_engines") or []:
                note = _clean(item, 100)
                if note:
                    unresponsive.add(note)
            kind = entry.get("kind") or "brand_image"
            for res in entry.get("results") or []:
                image_url = _clean_url(res.get("img_src")) or _clean_url(res.get("thumbnail_src"))
                page_url = _clean_url(res.get("url")) or image_url
                if not image_url:
                    continue
                page_host = _host(page_url)
                image_host = _host(image_url)
                cand_domain = entry.get("candidate_domain")
                cand_row = candidate_by_domain.get(str(cand_domain).lower()) if cand_domain else None
                for domain_cand, row_cand in candidate_by_domain.items():
                    if cand_row is None and (_host_matches(page_host, domain_cand) or _host_matches(image_host, domain_cand)):
                        cand_domain, cand_row = domain_cand, row_cand
                        break
                if cand_domain and not (_host_matches(page_host, cand_domain) or _host_matches(image_host, cand_domain)):
                    cand_domain, cand_row = None, None
                if cand_domain:
                    reference_type = "lookalike_domain"
                elif any(_host_matches(page_host or image_host, h) for h in official_hosts if h):
                    reference_type = "official_domain"
                else:
                    reference_type = "third_party_brand_reference"
                if kind == "fake_logo" and reference_type == "third_party_brand_reference":
                    reference_type = "third_party_brand_reference"
                record = {
                    "image_url": image_url,
                    "source_page_url": page_url or image_url,
                    "page_host": page_host,
                    "image_host": image_host,
                    "title": _clean(res.get("title"), 300),
                    "snippet": _clean(res.get("content"), 500),
                    "engine": _clean(res.get("engine"), 80),
                    "query": entry.get("query") or "",
                    "reference_type": reference_type,
                    "candidate_domain": cand_domain,
                    "candidate_state": cand_row.state if cand_row else entry.get("candidate_state"),
                }
                prev = discovered.get(image_url)
                rank = {"lookalike_domain": 0, "official_domain": 1, "third_party_brand_reference": 2}
                if prev is None or rank.get(record["reference_type"], 3) < rank.get(prev.get("reference_type"), 3):
                    discovered[image_url] = record
    elif queries:
        errors.append("SearXNG public image search is disabled or not configured; web logo search was skipped.")

    await _scan_candidate_pages(candidates, discovered, errors)

    image_items = sorted(
        discovered.values(),
        key=lambda i: ({"lookalike_domain": 0, "official_domain": 1, "third_party_brand_reference": 2}.get(i.get("reference_type") or "", 3), i.get("page_host") or "", i["image_url"]),
    )[:MAX_DISCOVERED_IMAGES]

    existing_matches = (await ctx.session.execute(select(LogoMatch).where(LogoMatch.company_id == ctx.company_id))).scalars().all()
    existing_map = {(m.image_url, str(m.logo_id)): m for m in existing_matches}
    new_matches: list[dict[str, Any]] = []
    all_matches: list[dict[str, Any]] = []
    images_checked = 0
    hash_errors: list[str] = []

    sem = asyncio.Semaphore(4)

    async def scan(item: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        async with sem:
            image = await _download_image(item["image_url"], official_only=False, errors=hash_errors)
            return item, image

    scanned = await asyncio.gather(*(scan(item) for item in image_items[:MAX_HASH_SCANS])) if logos else []
    for item, image in scanned:
        if image is None:
            continue
        images_checked += 1
        img_url = item["image_url"][:900]
        page_url = (item.get("source_page_url") or item["image_url"])[:900]
        page_host = (item.get("page_host") or _host(page_url)).removeprefix("www.")
        image_host = (item.get("image_host") or _host(item["image_url"])).removeprefix("www.")
        ref = item.get("reference_type") or "third_party_brand_reference"
        candidate = None
        for domain_cand, row_cand in candidate_by_domain.items():
            if _host_matches(page_host, domain_cand) or _host_matches(image_host, domain_cand):
                candidate = row_cand
                break
        if candidate is not None:
            ref = "lookalike_domain"
        elif any(_host_matches(page_host, h) for h in official_hosts if h):
            ref = "official_domain"
        elif ref == "lookalike_domain":
            ref = "third_party_brand_reference"
        for logo in logos:
            dist, sim = hash_similarity(logo.phash, image["phash"])
            if sim < LOGO_SIMILARITY_THRESHOLD:
                continue
            candidate_id = candidate.id if candidate is not None else None
            if ref == "official_domain":
                state = "Observed"
            elif ref == "lookalike_domain" and sim >= 0.92 and candidate is not None and candidate.state in ("Corroborated", "Verified impersonation"):
                state = "Corroborated"
            else:
                state = "Candidate"
            evidence_meta = {
                "content_type": image["content_type"],
                "width": image["width"],
                "height": image["height"],
                "page_title": item.get("title") or "",
                "distance_bits": 64,
                "page_host": page_host,
                "image_host": image_host,
                "reference_type": ref,
                "official_host": ref == "official_domain",
                "candidate_domain": candidate.candidate_domain if candidate is not None else item.get("candidate_domain"),
                "search_source": "SearXNG image search" if (base_url and enabled) else "public web image search",
                "engine": item.get("engine"),
                "query": item.get("query") or "",
                "phash": image["phash"],
                "similarity": sim,
                "logo_id": str(logo.id),
            }
            key = (img_url, str(logo.id))
            existing = existing_map.get(key)
            if existing is not None:
                if existing.verified_by is None and existing.state not in ("Verified", "Rejected"):
                    existing.candidate_id = candidate_id or existing.candidate_id
                    existing.source_url = page_url
                    existing.phash = image["phash"]
                    existing.hamming_distance = dist
                    existing.similarity = sim
                    existing.evidence = {**(existing.evidence or {}), **evidence_meta}
                    if existing.state == "Candidate" and state == "Corroborated":
                        existing.state = state
                    elif existing.state == "Candidate" and state == "Observed":
                        existing.state = state
                all_matches.append({"id": str(existing.id), "logo_id": str(logo.id), "image_url": img_url, "source_url": page_url, "similarity": sim, "state": existing.state, "reference_type": ref, "candidate_domain": candidate.candidate_domain if candidate is not None else None, "page_host": page_host, "existing": True})
                continue
            evidence = await save_evidence(
                ctx.session,
                tenant_id=ctx.tenant_id,
                company_id=ctx.company_id,
                investigation_id=ctx.investigation_id,
                kind="brand_logo_candidate_image",
                content=image["content"],
                content_type=image["content_type"],
                source=page_url,
                discovery_method="automatic web logo search and 64-bit pHash comparison",
                asset=page_host or ctx.domain,
                meta={"image_url": img_url, "phash": image["phash"], "similarity": sim, "logo_id": str(logo.id), **evidence_meta},
            )
            match = LogoMatch(
                tenant_id=ctx.tenant_id,
                company_id=ctx.company_id,
                logo_id=logo.id,
                candidate_id=candidate_id,
                image_url=img_url,
                source_url=page_url,
                phash=image["phash"],
                hamming_distance=dist,
                similarity=sim,
                state=state,
                evidence={"evidence_id": str(evidence.id), **evidence_meta},
                detection_source="Automatic web logo search and 64-bit pHash comparison",
            )
            ctx.session.add(match)
            await ctx.session.flush()
            existing_map[key] = match
            await upsert(
                ctx.session,
                UrlAsset,
                {
                    "tenant_id": ctx.tenant_id,
                    "company_id": ctx.company_id,
                    "investigation_id": ctx.investigation_id,
                    "hostname": (image_host or page_host or ctx.domain)[:255],
                    "url": item["image_url"][:4000],
                    "kind": "image",
                    "status_code": None,
                    "source": "Logo protection image search"[:120],
                    "first_seen": observed,
                    "observed_at": observed,
                },
                ["company_id", "url"],
                ["investigation_id", "kind", "source", "observed_at"],
            )
            match_info = {"id": str(match.id), "logo_id": str(logo.id), "image_url": img_url, "source_url": page_url, "similarity": sim, "state": state, "reference_type": ref, "candidate_domain": candidate.candidate_domain if candidate is not None else None, "page_host": page_host, "existing": False, "evidence_id": str(evidence.id), "logo_filename": logo.filename}
            new_matches.append(match_info)
            all_matches.append(match_info)
            if ref == "lookalike_domain":
                title = f"Lookalike logo match ({sim:.0%}): {page_host or (candidate.candidate_domain if candidate is not None else 'lookalike domain')}"
                severity = "high" if state == "Corroborated" else "medium"
                risk_score = 55.0 if state == "Corroborated" else 35.0
                confidence = 0.85
            elif ref == "official_domain":
                title = f"Official logo copy on company host: {page_host}"
                severity = "info"
                risk_score = 0.0
                confidence = 0.8
            else:
                title = f"Public logo match ({sim:.0%}) on third-party host: {page_host or 'unknown page'}"
                severity = "medium" if sim >= 0.9 else "low"
                risk_score = 35.0 if sim >= 0.9 else 20.0
                confidence = 0.75
            await add_finding(
                ctx,
                collector="logo_protection",
                category="brand",
                title=title[:400],
                description=(
                    f"An image found on {page_url} has {sim:.0%} perceptual-hash similarity to official logo '{logo.filename}'. "
                    f"Image URL: {img_url}. Reference type: {ref.replace('_', ' ')}. Match state: {state}. "
                    + (f"Lookalike candidate: {candidate.candidate_domain} ({candidate.state}). " if candidate is not None else "")
                    + "Similarity is not proof of counterfeiting; analyst verification is required."
                ),
                severity=severity,
                confidence=confidence,
                risk_score=risk_score,
                verification_state=state,
                asset=page_host or ctx.domain,
                source=item.get("engine") or "Public web image search",
                discovery_method="automatic web logo search, lookalike page scan and 64-bit pHash comparison",
                evidence_id=evidence.id,
                details={
                    "kind": "logo_match",
                    "match_id": str(match.id),
                    "logo_id": str(logo.id),
                    "image_url": img_url,
                    "source_url": page_url,
                    "similarity": sim,
                    "hamming_distance": dist,
                    "state": state,
                    "reference_type": ref,
                    "candidate_domain": candidate.candidate_domain if candidate is not None else None,
                    "page_host": page_host,
                    "phash": image["phash"],
                },
            )
            if state == "Corroborated":
                ctx.session.add(
                    ThreatEvent(
                        tenant_id=ctx.tenant_id,
                        company_id=ctx.company_id,
                        event_type="logo_fraud_corroborated",
                        title=f"Corroborated lookalike logo match on {page_host}",
                        description=f"An image on {page_url} has {sim:.0%} perceptual-hash similarity to an official company logo and appears on a corroborated lookalike domain. Similarity is not proof of counterfeiting; analyst verification is required.",
                        severity="high",
                        source="DWI Logo Protection",
                        occurred_at=observed,
                        meta={"image_url": img_url, "source_url": page_url, "similarity": sim, "logo_id": str(logo.id), "candidate_domain": candidate.candidate_domain if candidate is not None else None},
                    )
                )

    errors.extend(hash_errors)
    counts_by_ref: dict[str, int] = {}
    for m in all_matches:
        key = str(m.get("reference_type") or "third_party_brand_reference")
        counts_by_ref[key] = counts_by_ref.get(key, 0) + 1
    lookalike_matches = counts_by_ref.get("lookalike_domain", 0)
    corroborated_count = sum(1 for m in all_matches if m.get("state") == "Corroborated")

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="logo_protection_scan",
        content={
            "domain": ctx.domain,
            "official_logos": [{"id": str(l.id), "filename": l.filename, "phash": l.phash} for l in logos],
            "queries": [q["query"] for q in queries],
            "discovered_images": len(discovered),
            "images_checked": images_checked,
            "matches": [{k: v for k, v in m.items() if k not in ("existing", "evidence_id")} for m in all_matches],
            "counts": {"official_logos": len(logos), "added_logos": added_logos, "new_matches": len(new_matches), "lookalike_matches": lookalike_matches, "corroborated": corroborated_count},
            "errors": errors[:30],
            "unresponsive_engines": sorted(unresponsive),
            "scope_mode": ctx.scope_mode,
            "note": "Automatic logo protection compares publicly indexed images with official company logos by 64-bit pHash. Images are stored as evidence; source pages are not downloaded as documents. Similarity is not proof of counterfeiting.",
        },
        source="Official company website, SearXNG image search and lookalike candidate pages",
        discovery_method="automatic logo discovery and web logo similarity scan",
        asset=ctx.domain,
    )

    if logos:
        summary_title = f"Logo protection checked {images_checked} public image(s) and found {len(new_matches)} logo match(es)"
        summary_desc = (
            f"Used {len(logos)} official logo(s) as reference and compared {images_checked} public image(s) from "
            f"{queries_run} image search quer{'y' if queries_run == 1 else 'ies'} and {len(candidates)} lookalike candidate page(s). "
            f"Stored {len(new_matches)} new match(es): {lookalike_matches} on lookalike domains and {corroborated_count} corroborated. "
            "Similarity is not proof of fraud; analyst verification is required."
        )
    else:
        summary_title = "Logo protection could not find an official company logo to compare"
        summary_desc = (
            "No official logo is stored and automatic discovery from the company website returned no usable image. "
            "Upload an official logo in Brand Intelligence or configure SearXNG image search, then run a new investigation."
        )
    await add_finding(
        ctx,
        collector="logo_protection",
        category="brand",
        title=summary_title[:400],
        description=summary_desc + (f" Some queries or downloads failed: {'; '.join(errors[:3])}" if errors else ""),
        severity="info",
        confidence=0.8,
        risk_score=0.0,
        verification_state="Observed",
        asset=ctx.domain,
        source="DWI Logo Protection",
        discovery_method="automatic logo discovery and web logo similarity scan",
        evidence_id=evidence.id,
        details={
            "kind": "summary",
            "official_logos": len(logos),
            "added_logos": added_logos,
            "queries": len(queries),
            "discovered_images": len(discovered),
            "images_checked": images_checked,
            "matches": len(all_matches),
            "new_matches": len(new_matches),
            "lookalike_matches": lookalike_matches,
            "corroborated": corroborated_count,
            "errors": errors[:20],
            "unresponsive_engines": sorted(unresponsive)[:20],
        },
    )
    add_timeline(
        ctx,
        "collector_completed",
        f"Logo protection stored {len(logos)} official logo(s), checked {images_checked} image(s) and found {len(new_matches)} new logo match(es).",
    )

    partial = bool(errors) and (bool(logos) or images_checked > 0 or len(new_matches) > 0)
    return CollectorResult(
        records=added_logos + len(new_matches),
        partial=partial,
        error=("Some logo protection queries or downloads failed; results may be incomplete: " + "; ".join(errors[:3])) if partial else None,
        source_meta={
            "official_logos": len(logos),
            "added_logos": added_logos,
            "queries": len(queries),
            "discovered_images": len(discovered),
            "images_checked": images_checked,
            "matches": len(all_matches),
            "new_matches": len(new_matches),
            "lookalike_matches": lookalike_matches,
            "corroborated": corroborated_count,
            "errors": errors[:20],
            "unresponsive_engines": sorted(unresponsive)[:20],
        },
    )
