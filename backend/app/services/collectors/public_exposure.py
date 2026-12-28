from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

from sqlalchemy import select

from ...models import (
    BrandAlias,
    BrandLogo,
    BrandProfile,
    ImpersonationCandidate,
    LogoMatch,
    Subdomain,
    UrlAsset,
)
from ..domain import get_site_label
from ..evidence import save_evidence
from ..http_safe import FetchError, UnsafeTargetError, safe_request
from ..logo import compute_phash, hash_similarity, is_image_bytes
from ..searxng import get_config, search_many
from .base import (
    CollectorContext,
    CollectorError,
    CollectorResult,
    NotConfigured,
    add_finding,
    add_timeline,
    now,
    upsert,
)

DOC_EXTENSIONS = ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv", "txt", "zip", "rtf", "odt")
DOC_PAGE_TERMS = ("/docs", "/document", "/guide", "/manual", "/files", "/download", "documentation", "user guide", "manual")
SENSITIVE_TERMS = (
    "confidential",
    "internal only",
    "internal use",
    "do not share",
    "password",
    "credential",
    "secret",
    "payroll",
    "salary",
    "database",
    "backup",
    "dump",
    "kyc",
    "tax",
    "invoice",
    "contract",
    "merger",
    "acquisition",
    "passport",
    "bank details",
)
EXT_RE = re.compile(r"\.(" + "|".join(DOC_EXTENSIONS) + r")(?:$|[?#\s)\]])", re.IGNORECASE)
MAX_DOCUMENTS = 60
MAX_IMAGES = 35
MAX_HASH_SCANS = 18


def _clean(value: object, limit: int = 500) -> str:
    return " ".join(str(value or "").split())[:limit]


def _clean_url(url: object) -> str | None:
    raw = str(url or "").strip()
    try:
        p = urlsplit(raw)
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return None
    return urlunsplit((p.scheme, p.netloc, p.path or "/", p.query, ""))[:4000]


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _host_matches(host: str, domain: str) -> bool:
    h = (host or "").lower().removeprefix("www.")
    d = (domain or "").lower().removeprefix("www.")
    return bool(h and d and (h == d or h.endswith("." + d)))


def _path_extension(url: str) -> str | None:
    try:
        path = unquote(urlsplit(url).path or "").lower()
    except ValueError:
        return None
    name = path.rsplit("/", 1)[-1]
    if "." not in name:
        return None
    ext = name.rsplit(".", 1)[-1]
    return ext if ext in DOC_EXTENSIONS else None


def _extension_from_text(text: str) -> str | None:
    match = EXT_RE.search(text or "")
    return match.group(1).lower() if match else None


def _filename(url: str, title: str) -> str:
    try:
        path = unquote(urlsplit(url).path or "")
    except ValueError:
        path = ""
    name = path.rsplit("/", 1)[-1].strip()
    return name or _clean(title, 160) or url[:160]


def _sensitivity_flags(*values: str) -> list[str]:
    text = " ".join(v for v in values if v).lower()
    if not text:
        return []
    flags: list[str] = []
    for term in SENSITIVE_TERMS:
        if term not in flags and re.search(r"\b" + re.escape(term) + r"\b", text):
            flags.append(term)
    return flags


def _brand_terms(ctx: CollectorContext, aliases: list[str]) -> list[str]:
    label = (get_site_label(ctx.domain) or ctx.domain.split(".")[0]).replace("-", " ").strip()
    terms: list[str] = []
    for value in [ctx.company_name, label, *aliases]:
        term = _clean(value, 200)
        if len(term) < 3:
            continue
        if term.lower() not in {t.lower() for t in terms}:
            terms.append(term)
    return terms


async def _pHash_matches(
    ctx: CollectorContext,
    logos: list[BrandLogo],
    images: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int, list[str]]:
    """Compare downloaded image bytes with uploaded official logos. Only non-official references are scanned."""
    matches: list[dict[str, Any]] = []
    errors: list[str] = []
    candidates = [img for img in images if img.get("reference_type") in ("lookalike_domain", "third_party_brand_reference") and img.get("image_url")]
    candidates = candidates[:MAX_HASH_SCANS]
    if not logos or not candidates:
        return matches, 0, errors
    scanned = 0
    sem = asyncio.Semaphore(4)

    async def scan(img: dict[str, Any]) -> tuple[dict[str, Any], bytes | None, str | None, str | None, int | None, int | None, str | None]:
        async with sem:
            img_url = img["image_url"]
            try:
                resp = await safe_request(img_url, timeout=10, max_bytes=2_000_000)
            except (FetchError, UnsafeTargetError) as exc:
                return img, None, None, None, None, None, f"{_host(img_url) or 'image'}: {exc.__class__.__name__}"
            except Exception as exc:
                return img, None, None, None, None, None, f"{_host(img_url) or 'image'}: {exc.__class__.__name__}"
            if resp.status_code != 200 or len(resp.content) < 32:
                return img, None, None, None, None, None, None
            ok, fmt = is_image_bytes(resp.content)
            if not ok or fmt == "svg":
                return img, None, None, None, None, None, None
            ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
            if not ctype.startswith("image/") or ctype == "image/svg+xml":
                ctype = {"png": "image/png", "jpeg": "image/jpeg", "webp": "image/webp", "gif": "image/gif", "bmp": "image/bmp"}.get(fmt or "", "image/png")
            try:
                phash, width, height = compute_phash(resp.content)
            except ValueError:
                return img, None, None, None, None, None, None
            return img, resp.content, phash, ctype, width, height, None

    results = await asyncio.gather(*(scan(img) for img in candidates))
    for img, content, phash, ctype, width, height, scan_error in results:
        if scan_error:
            errors.append(scan_error)
        if content is None or phash is None:
            continue
        scanned += 1
        img_url = img["image_url"]
        page_url = img.get("source_page_url") or img_url
        for logo in logos:
            dist, sim = hash_similarity(logo.phash, phash)
            if sim < 0.8:
                continue
            existing = (
                await ctx.session.execute(
                    select(LogoMatch).where(
                        LogoMatch.company_id == ctx.company_id,
                        LogoMatch.image_url == img_url[:900],
                        LogoMatch.logo_id == logo.id,
                    )
                )
            ).scalars().first()
            if existing is not None:
                matches.append({"logo_id": str(logo.id), "image_url": img_url, "similarity": sim, "state": existing.state, "existing": True})
                continue
            ev = await save_evidence(
                ctx.session,
                tenant_id=ctx.tenant_id,
                company_id=ctx.company_id,
                investigation_id=ctx.investigation_id,
                kind="brand_logo_candidate_image",
                content=content,
                content_type=ctype or "image/png",
                source=page_url,
                discovery_method="SearXNG image search and 64-bit pHash comparison",
                asset=_host(page_url) or ctx.domain,
                meta={"image_url": img_url, "phash": phash, "similarity": sim, "logo_id": str(logo.id), "page_title": img.get("title"), "reference_type": img.get("reference_type"), "query": img.get("query")},
            )
            state = "Corroborated" if (img.get("reference_type") == "lookalike_domain" and sim >= 0.92 and img.get("candidate_state") == "Corroborated") else "Candidate"
            match = LogoMatch(
                tenant_id=ctx.tenant_id,
                company_id=ctx.company_id,
                logo_id=logo.id,
                candidate_id=None,
                image_url=img_url[:900],
                source_url=page_url[:900],
                phash=phash,
                hamming_distance=dist,
                similarity=sim,
                state=state,
                evidence={
                    "evidence_id": str(ev.id),
                    "content_type": ctype,
                    "width": width,
                    "height": height,
                    "page_title": (img.get("title") or "")[:300],
                    "distance_bits": 64,
                    "page_host": img.get("page_host"),
                    "reference_type": img.get("reference_type"),
                    "candidate_domain": img.get("candidate_domain"),
                    "search_source": "SearXNG image search",
                    "engine": img.get("engine"),
                    "query": img.get("query") or "",
                },
                detection_source="SearXNG image search and 64-bit pHash comparison",
            )
            ctx.session.add(match)
            await ctx.session.flush()
            matches.append({"id": str(match.id), "logo_id": str(logo.id), "image_url": img_url, "similarity": sim, "hamming_distance": dist, "state": state, "existing": False})
    return matches, scanned, errors


async def run(ctx: CollectorContext) -> CollectorResult:
    observed = now()
    base, enabled = await get_config(ctx.session)
    if not enabled:
        raise NotConfigured(
            "SearXNG public exposure search is disabled in Settings > Integrations.",
            meta={"reason": "disabled"},
        )
    if not base:
        raise NotConfigured(
            "SearXNG is not configured. Set the SearXNG base URL in Settings > Integrations or set DWI_SEARXNG_URL.",
            meta={"reason": "not_configured"},
        )

    subs = (
        await ctx.session.execute(
            select(Subdomain)
            .where(Subdomain.company_id == ctx.company_id, Subdomain.resolution_status == "resolved")
            .order_by(Subdomain.subdomain)
            .limit(40)
        )
    ).scalars().all()
    extra_hosts = [s.subdomain for s in subs if s.subdomain.lower() != ctx.domain.lower()][:3]

    aliases = [a.alias for a in (await ctx.session.execute(select(BrandAlias).where(BrandAlias.company_id == ctx.company_id))).scalars().all()]
    profile = (await ctx.session.execute(select(BrandProfile).where(BrandProfile.company_id == ctx.company_id))).scalar_one_or_none()
    if profile and profile.brand_names:
        aliases.extend(profile.brand_names)
    brand_terms = _brand_terms(ctx, aliases)
    official_hosts = {ctx.domain.lower().removeprefix("www.")}
    if profile:
        for raw in profile.authorized_urls or []:
            host = _host(raw if "://" in str(raw) else f"https://{raw}")
            if host:
                official_hosts.add(host.removeprefix("www."))

    candidate_rows = (
        await ctx.session.execute(
            select(ImpersonationCandidate)
            .where(ImpersonationCandidate.company_id == ctx.company_id, ImpersonationCandidate.state != "Rejected")
            .order_by(ImpersonationCandidate.similarity_score.desc())
            .limit(20)
        )
    ).scalars().all()
    candidate_rows = sorted(candidate_rows, key=lambda c: (0 if c.state == "Corroborated" else 1, 0 if (c.dns or {}).get("a") else 1, -(c.similarity_score or 0)))
    candidates = candidate_rows[:4]
    candidate_by_domain = {c.candidate_domain.lower(): c for c in candidates}

    # Grouped filetype queries reduce the number of searches sent to the SearXNG engines.
    doc_queries: list[dict[str, Any]] = [
        {"query": f"site:{ctx.domain} (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:rtf OR filetype:odt)", "kind": "filetype", "categories": None, "limit": 20},
        {"query": f"site:{ctx.domain} (filetype:xls OR filetype:xlsx OR filetype:csv)", "kind": "filetype", "categories": None, "limit": 20},
        {"query": f"site:{ctx.domain} (filetype:ppt OR filetype:pptx)", "kind": "filetype", "categories": None, "limit": 15},
        {"query": f"site:{ctx.domain} (filetype:zip OR filetype:txt)", "kind": "filetype", "categories": None, "limit": 15},
        {"query": f'site:{ctx.domain} (documentation OR "user guide" OR manual)', "kind": "docs_page", "categories": None, "limit": 20},
        {"query": f'"{ctx.domain}" (filetype:pdf OR filetype:doc OR filetype:docx)', "kind": "external_doc", "categories": None, "limit": 15},
        {"query": f'"{ctx.domain}" (filetype:xls OR filetype:xlsx OR filetype:csv)', "kind": "external_doc", "categories": None, "limit": 15},
    ]
    for host in extra_hosts[:2]:
        doc_queries.append({"query": f"site:{host} (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx)", "kind": "filetype", "categories": None, "limit": 10})

    image_queries: list[dict[str, Any]] = []
    for term in brand_terms[:2]:
        image_queries.append({"query": f"{term} logo", "kind": "brand_image", "categories": "images", "limit": 30})
    image_queries.append({"query": f"site:{ctx.domain}", "kind": "official_image", "categories": "images", "limit": 30})
    for cand in candidates[:3]:
        image_queries.append({"query": f"site:{cand.candidate_domain}", "kind": "candidate_image", "categories": "images", "limit": 20, "candidate_domain": cand.candidate_domain})

    # Sequential, paced queries avoid triggering per-engine rate limits in SearXNG's upstream engines.
    doc_batch = await search_many(base, doc_queries, concurrency=1, timeout=18.0, delay_seconds=0.4)
    image_batch = await search_many(base, image_queries, concurrency=1, timeout=18.0, delay_seconds=0.4)
    errors: list[str] = []
    unresponsive: set[str] = set()
    degraded_queries: list[str] = []
    for batch, category in ((doc_batch, "document"), (image_batch, "image")):
        for entry in batch["queries"]:
            if not entry.get("ok"):
                errors.append(f"{entry.get('query')}: {entry.get('error')}")
                degraded_queries.append(category)
                continue
            engine_notes = [str(item)[:100] for item in (entry.get("unresponsive_engines") or []) if item]
            for item in engine_notes:
                unresponsive.add(item)
            if not entry.get("results") and engine_notes:
                degraded_queries.append(category)

    success_queries = int(doc_batch["ok_count"]) + int(image_batch["ok_count"])
    if success_queries == 0:
        raise CollectorError("SearXNG public exposure search failed. " + ("; ".join(errors[:3]) if errors else "No query succeeded."))

    # ---------------- documents
    documents: dict[str, dict[str, Any]] = {}
    for entry in doc_batch["queries"]:
        if not entry.get("ok"):
            continue
        kind = entry.get("kind") or "filetype"
        for res in entry.get("results") or []:
            url = _clean_url(res.get("url"))
            if not url:
                continue
            host = _host(url)
            title = _clean(res.get("title"), 300)
            snippet = _clean(res.get("content"), 600)
            path_ext = _path_extension(url)
            text_ext = _extension_from_text(f"{url} {title} {snippet}")
            lower_all = f"{url} {title} {snippet}".lower()
            if kind in ("filetype", "docs_page"):
                if not _host_matches(host, ctx.domain):
                    continue
                if kind == "filetype":
                    file_type = path_ext or text_ext or entry.get("extension") or "document"
                    if path_ext is None and text_ext is None:
                        # Result has no document extension; keep only when the engine matched a filetype query and the URL clearly looks like a file endpoint.
                        if not any(part in (urlsplit(url).path or "").lower() for part in ("/download", "/file", "/attachment")):
                            continue
                else:
                    if path_ext is None and not any(term in lower_all for term in DOC_PAGE_TERMS):
                        continue
                    file_type = path_ext or "web_page"
            else:
                domain_hit = ctx.domain.lower() in lower_all
                brand_hit = any(term.lower() in lower_all for term in brand_terms if len(term) >= 5)
                if not domain_hit and not brand_hit:
                    continue
                file_type = path_ext or text_ext or entry.get("extension") or "document"
                if file_type == "document" and path_ext is None and text_ext is None:
                    continue
            flags = _sensitivity_flags(url, title, snippet)
            filename = _filename(url, title)
            # File results can carry an unrelated search-title (for example a site or template name); show the filename for file hits.
            display_title = filename if kind in ("filetype", "external_doc") else (title or filename)
            record = {
                "url": url,
                "hostname": host,
                "file_type": file_type,
                "title": display_title,
                "engine_title": title,
                "filename": filename,
                "snippet": snippet,
                "engine": _clean(res.get("engine"), 80),
                "query": entry.get("query") or "",
                "sensitivity_flags": flags,
                "in_scope": _host_matches(host, ctx.domain),
                "source_kind": kind,
                "downloaded": False,
            }
            existing = documents.get(url)
            if existing is None:
                documents[url] = record
            else:
                if not existing.get("title") and record["title"]:
                    existing["title"] = record["title"]
                if not existing.get("snippet") and record["snippet"]:
                    existing["snippet"] = record["snippet"]
                existing["sensitivity_flags"] = sorted(set(existing.get("sensitivity_flags") or []) | set(record["sensitivity_flags"]))
                for eng in [record["engine"]]:
                    if eng and eng not in str(existing.get("engine") or ""):
                        existing["engine"] = ", ".join(filter(None, [existing.get("engine"), eng]))[:120]
    document_list = sorted(
        documents.values(),
        key=lambda d: (0 if d.get("in_scope") else 1, 0 if d.get("sensitivity_flags") else 1, d.get("file_type") or "", d["url"]),
    )[:MAX_DOCUMENTS]
    if not document_list and "document" in degraded_queries:
        errors.append("Document queries got no usable response from the SearXNG engines (rate limit, timeout or engine error).")

    # ---------------- images
    images: dict[str, dict[str, Any]] = {}
    for entry in image_batch["queries"]:
        if not entry.get("ok"):
            continue
        kind = entry.get("kind") or "brand_image"
        for res in entry.get("results") or []:
            page_url = _clean_url(res.get("url"))
            if not page_url:
                continue
            image_url = _clean_url(res.get("img_src")) or _clean_url(res.get("thumbnail_src"))
            if not image_url:
                continue
            thumbnail_url = _clean_url(res.get("thumbnail_src")) or ""
            page_host = _host(page_url)
            image_host = _host(image_url)
            title = _clean(res.get("title"), 300)
            snippet = _clean(res.get("content"), 600)
            marker = f"{page_url} {image_url} {title} {snippet}".lower()

            official = any(_host_matches(page_host, h) or _host_matches(image_host, h) for h in official_hosts if h)
            cand_domain = None
            cand_row = None
            for domain_cand, row_cand in candidate_by_domain.items():
                if _host_matches(page_host, domain_cand) or _host_matches(image_host, domain_cand):
                    cand_domain = domain_cand
                    cand_row = row_cand
                    break
            if official:
                reference_type = "official_domain"
            elif cand_domain:
                reference_type = "lookalike_domain"
            else:
                domain_hit = ctx.domain.lower() in marker
                brand_hit = any(term.lower() in marker for term in brand_terms if len(term) >= 5)
                if not domain_hit and not brand_hit:
                    continue
                reference_type = "third_party_brand_reference"

            record = {
                "image_url": image_url,
                "thumbnail_url": thumbnail_url,
                "source_page_url": page_url,
                "page_host": page_host,
                "image_host": image_host,
                "title": title or _filename(page_url, title),
                "snippet": snippet,
                "engine": _clean(res.get("engine"), 80),
                "query": entry.get("query") or "",
                "reference_type": reference_type,
                "candidate_domain": cand_domain,
                "candidate_state": cand_row.state if cand_row else None,
            }
            existing = images.get(image_url)
            if existing is None:
                images[image_url] = record
            else:
                # Prefer a stronger reference type and a real page URL.
                rank = {"lookalike_domain": 0, "official_domain": 1, "third_party_brand_reference": 2}
                if rank.get(record["reference_type"], 3) < rank.get(existing.get("reference_type"), 3):
                    record["candidate_domain"] = record.get("candidate_domain") or existing.get("candidate_domain")
                    record["candidate_state"] = record.get("candidate_state") or existing.get("candidate_state")
                    images[image_url] = record
                elif existing.get("source_page_url") == existing.get("image_url") and page_url != image_url:
                    existing["source_page_url"] = page_url
                    existing["page_host"] = page_host
                    existing["title"] = title or existing.get("title")

    images_list = sorted(
        images.values(),
        key=lambda i: ({"lookalike_domain": 0, "official_domain": 1, "third_party_brand_reference": 2}.get(i.get("reference_type") or "", 3), i.get("page_host") or "", i["image_url"]),
    )[:MAX_IMAGES]
    if not images_list and "image" in degraded_queries:
        errors.append("Image queries got no usable response from the SearXNG engines (rate limit, timeout or engine error).")

    # Compare non-official images with uploaded official logos when available.
    logos = (await ctx.session.execute(select(BrandLogo).where(BrandLogo.company_id == ctx.company_id))).scalars().all()
    image_matches, images_scanned, hash_errors = await _pHash_matches(ctx, list(logos), images_list)
    errors.extend(hash_errors)
    matches_by_image: dict[str, list[dict[str, Any]]] = {}
    for match in image_matches:
        matches_by_image.setdefault(match.get("image_url") or "", []).append(match)
    for img in images_list:
        found = matches_by_image.get(img["image_url"])
        if found:
            img["logo_matches"] = [{"similarity": m.get("similarity"), "state": m.get("state"), "logo_id": m.get("logo_id"), "match_id": m.get("id")} for m in found]

    # ---------------- persist URL assets, findings, evidence
    for doc in document_list:
        await upsert(
            ctx.session,
            UrlAsset,
            {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "hostname": doc["hostname"][:255] or ctx.domain,
                "url": doc["url"][:4000],
                "kind": "document",
                "status_code": None,
                "source": f"SearXNG ({doc['engine'] or 'public search'})"[:120],
                "first_seen": observed,
                "observed_at": observed,
            },
            ["company_id", "url"],
            ["investigation_id", "kind", "source", "observed_at"],
        )
    for img in images_list:
        await upsert(
            ctx.session,
            UrlAsset,
            {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "hostname": (img.get("image_host") or img.get("page_host") or ctx.domain)[:255],
                "url": img["image_url"][:4000],
                "kind": "image",
                "status_code": None,
                "source": f"SearXNG image search ({img['engine'] or 'public search'})"[:120],
                "first_seen": observed,
                "observed_at": observed,
            },
            ["company_id", "url"],
            ["investigation_id", "kind", "source", "observed_at"],
        )

    doc_counts: dict[str, int] = {}
    for doc in document_list:
        type_key = doc.get("file_type") or "document"
        doc_counts[type_key] = doc_counts.get(type_key, 0) + 1
    image_counts: dict[str, int] = {}
    for img in images_list:
        type_key = img.get("reference_type") or "image"
        image_counts[type_key] = image_counts.get(type_key, 0) + 1

    evidence_content = {
        "domain": ctx.domain,
        "queries": {"documents": [q["query"] for q in doc_queries], "images": [q["query"] for q in image_queries]},
        "documents": document_list[:100],
        "images": images_list[:80],
        "logo_matches": [{k: v for k, v in m.items() if k != "existing"} for m in image_matches],
        "counts": {"documents": len(document_list), "images": len(images_list), "documents_by_type": doc_counts, "images_by_reference_type": image_counts, "images_hashed": images_scanned},
        "errors": errors[:30],
        "unresponsive_engines": sorted(unresponsive),
        "scope_mode": ctx.scope_mode,
        "note": "SearXNG search is passive. Documents were not downloaded or opened. Search index results can be stale and are not exhaustive.",
    }
    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="public_exposure_search",
        content=evidence_content,
        source="SearXNG public search",
        discovery_method="passive SearXNG document and image search",
        asset=ctx.domain,
    )

    for doc in document_list:
        flags = doc.get("sensitivity_flags") or []
        severity = "medium" if flags else "info"
        filename = _filename(doc["url"], doc.get("title") or "")
        title_prefix = "Potentially sensitive exposed document" if flags else "Publicly indexed document"
        await add_finding(
            ctx,
            collector="public_exposure",
            category="public_exposure",
            title=f"{title_prefix}: {filename}"[:400],
            description=(
                f"SearXNG ({doc.get('engine') or 'public search'}) returned this {str(doc.get('file_type') or 'document').upper()} result for query '{doc.get('query')}'. "
                f"URL: {doc['url']} "
                + (f"Search title: {doc.get('engine_title')}. " if doc.get("engine_title") else "")
                + (f"Search snippet: {doc.get('snippet')[:300]} " if doc.get("snippet") else "")
                + (f"Filename or snippet contains sensitivity terms: {', '.join(flags)}. " if flags else "")
                + "The file was not downloaded or opened. Search index results can be stale; confirm with the asset owner."
            ),
            severity=severity,
            confidence=0.72,
            risk_score=25 if flags else 0.0,
            verification_state="Observed",
            asset=doc.get("hostname") or ctx.domain,
            source="SearXNG public search",
            discovery_method="passive SearXNG web search",
            evidence_id=evidence.id,
            details={"kind": "document", **doc},
        )

    for img in images_list:
        ref = img.get("reference_type")
        if ref == "lookalike_domain":
            strong = img.get("candidate_state") in ("Corroborated", "Verified impersonation")
            severity = "medium" if strong else "low"
            risk_score = 35.0 if strong else 15.0
            heading = f"Image on lookalike candidate domain: {img.get('page_host') or img.get('candidate_domain')}"
        elif ref == "third_party_brand_reference":
            severity = "info"
            risk_score = 0.0
            heading = f"Public brand image reference on {img.get('page_host') or 'third-party page'}"
        else:
            severity = "info"
            risk_score = 0.0
            heading = f"Public image indexed on official host: {img.get('page_host') or ctx.domain}"
        await add_finding(
            ctx,
            collector="public_exposure",
            category="public_exposure",
            title=heading[:400],
            description=(
                f"SearXNG image search ({img.get('engine') or 'public search'}) returned an image for query '{img.get('query')}'. "
                f"Image URL: {img['image_url']} · Page: {img.get('source_page_url')} "
                + (f"Title: {img.get('title')}. " if img.get("title") else "")
                + (f"Lookalike candidate: {img.get('candidate_domain')} (state {img.get('candidate_state') or 'Candidate'}). " if ref == "lookalike_domain" else "")
                + (f"{len(img.get('logo_matches') or [])} logo similarity match(es) found. " if img.get("logo_matches") else "")
                + "Image references are indexed public pages and are not proof of counterfeiting."
            ),
            severity=severity,
            confidence=0.7 if ref != "lookalike_domain" else 0.75,
            risk_score=risk_score,
            verification_state="Observed" if not img.get("logo_matches") else "Corroborated",
            asset=img.get("page_host") or img.get("image_host") or ctx.domain,
            source="SearXNG image search",
            discovery_method="passive SearXNG image search" + (" and 64-bit pHash comparison" if img.get("logo_matches") else ""),
            evidence_id=evidence.id,
            details={"kind": "image", **img},
        )

    for match in image_matches:
        if match.get("existing"):
            continue
        sim = float(match.get("similarity") or 0.0)
        await add_finding(
            ctx,
            collector="public_exposure",
            category="public_exposure",
            title=f"Logo similarity match ({sim:.0%}): {_host(match.get('image_url') or '') or 'public image'}"[:400],
            description=(
                f"An image discovered through SearXNG image search has {sim:.0%} perceptual-hash similarity to an uploaded official logo. "
                f"Image URL: {match.get('image_url')}. Match state: {match.get('state')}. Similarity is not proof of counterfeiting; analyst verification is required."
            ),
            severity="medium",
            confidence=0.8,
            risk_score=40.0 if match.get("state") == "Corroborated" else 25.0,
            verification_state=match.get("state") or "Candidate",
            asset=_host(match.get("image_url") or "") or ctx.domain,
            source="SearXNG image search",
            discovery_method="SearXNG image search and 64-bit pHash comparison",
            evidence_id=evidence.id,
            details={"kind": "logo_match", "image_url": match.get("image_url"), "logo_id": match.get("logo_id"), "match_id": match.get("id"), "similarity": sim, "state": match.get("state")},
        )

    if document_list or images_list:
        summary_title = f"SearXNG public exposure search found {len(document_list)} document(s) and {len(images_list)} image reference(s)"
    else:
        summary_title = "SearXNG public exposure search returned no documents or images"
    summary_details = {
        "kind": "summary",
        "documents": len(document_list),
        "images": len(images_list),
        "documents_by_type": doc_counts,
        "images_by_reference_type": image_counts,
        "images_hashed": images_scanned,
        "logo_matches": sum(1 for m in image_matches if not m.get("existing")),
        "sensitive_documents": sum(1 for d in document_list if d.get("sensitivity_flags")),
        "queries": {"documents": len(doc_queries), "images": len(image_queries)},
        "errors": errors[:20],
        "unresponsive_engines": sorted(unresponsive)[:20],
        "scope_mode": ctx.scope_mode,
    }
    await add_finding(
        ctx,
        collector="public_exposure",
        category="public_exposure",
        title=summary_title[:400],
        description=(
            f"Passive SearXNG search checked {len(doc_queries)} document quer{'y' if len(doc_queries) == 1 else 'ies'} and {len(image_queries)} image quer{'y' if len(image_queries) == 1 else 'ies'} for {ctx.domain} "
            f"and stored {len(document_list)} document(s) ({', '.join(f'{v} {k}' for k, v in sorted(doc_counts.items())) or 'none'}) and {len(images_list)} image reference(s). "
            "Documents were not downloaded or opened. Image references include official-site images, lookalike-domain images and third-party brand mentions. "
            "Search index results can be stale and are not exhaustive."
            + (f" {len(errors)} quer{'y' if len(errors) == 1 else 'ies'} failed." if errors else "")
            + (f" Unresponsive engines: {', '.join(sorted(unresponsive)[:5])}." if unresponsive else "")
        ),
        severity="info",
        confidence=0.75,
        asset=ctx.domain,
        source="SearXNG public search",
        discovery_method="passive SearXNG document and image search",
        evidence_id=evidence.id,
        details=summary_details,
    )
    add_timeline(ctx, "collector_completed", f"Public exposure collector stored {len(document_list)} document(s) and {len(images_list)} image reference(s) from SearXNG.")

    partial = bool(errors) and (len(document_list) + len(images_list) > 0)
    return CollectorResult(
        records=len(document_list) + len(images_list),
        partial=partial,
        error=("Some SearXNG queries failed or engines were unavailable; results may be incomplete: " + "; ".join(errors[:3])) if partial else None,
        source_meta={
            "documents": len(document_list),
            "images": len(images_list),
            "documents_by_type": doc_counts,
            "images_by_reference_type": image_counts,
            "queries": {"documents": len(doc_queries), "images": len(image_queries)},
            "failed_queries": len(errors),
            "degraded_queries": degraded_queries[:20],
            "unresponsive_engines": sorted(unresponsive)[:20],
            "errors": errors[:20],
            "logo_matches": sum(1 for m in image_matches if not m.get("existing")),
        },
    )
