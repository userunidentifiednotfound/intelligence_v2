from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup
from fastapi import APIRouter, File, HTTPException, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from ..deps import AuthContext, Db, CurrentAuth
from ..models import (
    ApiIntegration,
    AuditLog,
    BrandAlias,
    BrandLogo,
    BrandProfile,
    Company,
    Evidence,
    ImpersonationCandidate,
    ImpersonationResult,
    LogoMatch,
    Repository,
    ThreatEvent,
)
from ..services import logo as logo_service
from ..services.brand_similarity import levenshtein, skeleton
from ..services.logo_web import build_logo_queries, discover_logo_urls_from_page, is_html_document, search_surface_web_images
from ..services.domain import get_site_label
from ..services.evidence import read_artifact, save_evidence, write_artifact
from ..config import get_settings
from ..services.http_safe import FetchError, USER_AGENT, UnsafeTargetError, safe_request
from ..services.providers import effective_credentials
from ..services.searxng import resolve_base_url
from .serializers import row, rows

router = APIRouter(prefix="/api", tags=["brand"])

CANDIDATE_STATES = {"Candidate", "Observed", "Corroborated", "Verified impersonation", "Rejected"}
LOGO_STATES = {"Candidate", "Observed", "Corroborated", "Verified", "Rejected"}
RESULT_STATES = {"Candidate", "Observed", "Corroborated", "Verified", "Rejected"}
IMPERSONATION_SUFFIXES = ("support", "help", "verify", "secure", "official", "service", "billing", "login", "team", "care", "account", "security", "admin")


class BrandProfileIn(BaseModel):
    brand_names: list[str] = Field(default_factory=list, max_length=30)
    authorized_urls: list[str] = Field(default_factory=list, max_length=30)
    notes: str | None = Field(default=None, max_length=4000)


class StateIn(BaseModel):
    state: str
    notes: str | None = Field(default=None, max_length=2000)


async def _company(session, company_id: uuid.UUID) -> Company:
    company = await session.get(Company, company_id)
    if not company:
        raise HTTPException(status_code=404, detail="Company not found.")
    return company


@router.put("/companies/{company_id}/brand")
async def update_brand_profile(company_id: uuid.UUID, body: BrandProfileIn, session: Db, auth: CurrentAuth):
    if not auth.can("brand.manage"):
        raise HTTPException(status_code=403, detail="You do not have permission to manage brand settings.")
    company = await _company(session, company_id)
    names = []
    for n in body.brand_names:
        name = n.strip()[:200]
        if name and name.lower() not in {x.lower() for x in names}:
            names.append(name)
    urls = []
    for u in body.authorized_urls:
        u = u.strip()
        if not u:
            continue
        if not u.startswith(("http://", "https://")):
            u = "https://" + u
        if len(u) <= 500 and u not in urls:
            urls.append(u)
    profile = (await session.execute(select(BrandProfile).where(BrandProfile.company_id == company_id))).scalar_one_or_none()
    if profile is None:
        profile = BrandProfile(tenant_id=company.tenant_id, company_id=company_id)
        session.add(profile)
    profile.brand_names = names
    profile.authorized_urls = urls
    profile.notes = (body.notes or "").strip() or None
    await session.execute(delete(BrandAlias).where(BrandAlias.company_id == company_id))
    for name in names:
        session.add(BrandAlias(tenant_id=company.tenant_id, company_id=company_id, alias=name, kind="alias"))
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="brand.profile_updated", resource_type="company", resource_id=str(company_id), details={"brand_names": len(names), "authorized_urls": len(urls)}))
    await session.flush()
    return row(profile)


@router.post("/companies/{company_id}/brand/logos", status_code=201)
async def upload_logo(company_id: uuid.UUID, session: Db, auth: CurrentAuth, file: UploadFile = File(...)):
    if not auth.can("brand.manage"):
        raise HTTPException(status_code=403, detail="You do not have permission to manage brand logos.")
    company = await _company(session, company_id)
    data = await file.read(5_000_001)
    if len(data) > 5_000_000:
        raise HTTPException(status_code=413, detail="Logo file must be 5 MB or smaller.")
    if not data:
        raise HTTPException(status_code=422, detail="The uploaded file is empty.")
    ctype = (file.content_type or "").split(";")[0].strip().lower()
    if ctype not in logo_service.ALLOWED_LOGO_TYPES:
        sniffed = logo_service.sniff_image_type(data)
        if sniffed:
            ctype = sniffed
    if ctype not in logo_service.ALLOWED_LOGO_TYPES:
        raise HTTPException(status_code=422, detail="Logo must be a PNG, JPEG, WebP or SVG image.")
    try:
        data, ctype = logo_service.normalize_logo_image(data, ctype)
        phash, width, height = logo_service.compute_phash(data)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    sha, uri = write_artifact(data)
    filename = logo_service.filename_for_content_type(file.filename or "logo", ctype)
    logo = BrandLogo(
        tenant_id=company.tenant_id, company_id=company.id, filename=filename, content_type=ctype,
        sha256=sha, phash=phash, width=width, height=height, storage_uri=uri, uploaded_by=auth.id,
    )
    session.add(logo)
    await save_evidence(
        session, tenant_id=company.tenant_id, company_id=company.id, investigation_id=None, kind="brand_logo_original",
        content=data, content_type=ctype, source=f"uploaded logo: {filename}", discovery_method="authorized analyst upload",
        asset=company.primary_domain, meta={"filename": filename, "phash": phash, "sha256": sha, "uploaded_by": auth.username},
    )
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="brand.logo_uploaded", resource_type="company", resource_id=str(company.id), details={"filename": filename, "sha256": sha}))
    await session.flush()
    return {**row(logo, exclude=("storage_uri",)), "image_url": f"/api/brand/logos/{logo.id}/image"}


@router.get("/brand/logos/{logo_id}/image")
async def logo_image(logo_id: uuid.UUID, session: Db, auth: CurrentAuth):
    logo = await session.get(BrandLogo, logo_id)
    if not logo:
        raise HTTPException(status_code=404, detail="Logo not found.")
    try:
        data = read_artifact(logo.storage_uri)
    except Exception:
        raise HTTPException(status_code=500, detail="Logo artifact could not be read.")
    return Response(content=data, media_type=logo.content_type, headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=60"})


@router.delete("/companies/{company_id}/brand/logos/{logo_id}")
async def delete_logo(company_id: uuid.UUID, logo_id: uuid.UUID, session: Db, auth: CurrentAuth):
    if not auth.can("brand.manage"):
        raise HTTPException(status_code=403, detail="You do not have permission to manage brand logos.")
    await _company(session, company_id)
    logo = await session.get(BrandLogo, logo_id)
    if not logo or logo.company_id != company_id:
        raise HTTPException(status_code=404, detail="Logo not found.")
    await session.delete(logo)
    session.add(AuditLog(tenant_id=logo.tenant_id, user_id=auth.id, action="brand.logo_deleted", resource_type="brand_logo", resource_id=str(logo.id)))
    await session.flush()
    return {"ok": True}


def _absolute_image(base_url: str, src: str) -> str | None:
    src = src.strip()
    if not src or src.startswith(("data:", "javascript:", "blob:")):
        return None
    try:
        u = urljoin(base_url, src)
        p = urlsplit(u)
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return None
    return u.split("#")[0]


async def _find_logo_url(company: Company) -> list[str] | None:
    """Try to discover the company's official logo URL from its primary domain."""
    base = f"https://{company.primary_domain}"
    logo_imgs: list[str] = []
    bundle_logos: list[str] = []
    meta_imgs: list[str] = []
    icon_imgs: list[str] = []
    fallback_imgs: list[str] = []
    try:
        page = await safe_request(base + "/", timeout=12, max_bytes=500_000)
        final = page.final_url or base + "/"
        soup = BeautifulSoup(page.content[:500_000], "html.parser")
        brand_tokens = [company.name or "", (company.primary_domain or "").split(".")[0].replace("-", " ")]
        bundle_logos = await discover_logo_urls_from_page(page.content[:500_000], final, brand_tokens, limit=10)
        # Header/body logo images first: the main wordmark is the best reference for surface-web copy matching.
        for img in soup.find_all("img"):
            alt = (img.get("alt") or "").lower()
            src = str(img.get("src") or "")
            cls = " ".join(img.get("class") or []).lower()
            ident = (img.get("id") or "").lower()
            u = _absolute_image(final, src)
            if not u:
                continue
            if "logo" in alt or "logo" in src.lower() or "logo" in cls or "logo" in ident:
                if u not in logo_imgs:
                    logo_imgs.append(u)
            elif u not in fallback_imgs:
                fallback_imgs.append(u)
        # Open Graph / Twitter images.
        for prop in ("og:image", "og:image:url", "twitter:image", "twitter:image:src"):
            for meta in soup.find_all("meta", property=prop) + soup.find_all("meta", attrs={"name": prop}):
                u = _absolute_image(final, str(meta.get("content") or ""))
                if u and u not in meta_imgs:
                    meta_imgs.append(u)
        # Icons as reference fallback.
        for rel in ("apple-touch-icon", "apple-touch-icon-precomposed", "icon", "shortcut icon", "mask-icon"):
            for tag in soup.find_all("link", rel=lambda v: v and rel in (v if isinstance(v, list) else [v])):
                u = _absolute_image(final, str(tag.get("href") or ""))
                if u and u not in icon_imgs:
                    icon_imgs.append(u)
    except (FetchError, UnsafeTargetError):
        pass
    candidates: list[str] = []
    for u in (*logo_imgs, *bundle_logos, *meta_imgs, *icon_imgs):
        if u not in candidates:
            candidates.append(u)
    # Common fallback paths.
    for path in ("/favicon.ico", "/favicon.svg", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/logo.png", "/logo.svg", "/images/logo.png"):
        u = base + path
        if u not in candidates:
            candidates.append(u)
    return candidates


@router.post("/companies/{company_id}/brand/logos/fetch", status_code=201)
async def fetch_logo(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    if not auth.can("brand.manage"):
        raise HTTPException(status_code=403, detail="You do not have permission to manage brand logos.")
    company = await _company(session, company_id)
    candidates = await _find_logo_url(company)
    if not candidates:
        raise HTTPException(status_code=404, detail="No logo URL could be discovered for this company.")
    errors: list[str] = []
    already_stored = None
    already_stored_url = None
    added: list[dict[str, Any]] = []
    for url in candidates[:16]:
        try:
            resp = await safe_request(url, timeout=12, max_bytes=2_000_000)
        except (FetchError, UnsafeTargetError) as exc:
            errors.append(f"{url}: {exc.__class__.__name__}")
            continue
        if resp.status_code != 200:
            errors.append(f"{url}: HTTP {resp.status_code}")
            continue
        declared = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
        if not declared.startswith("image/"):
            sniffed = logo_service.sniff_image_type(resp.content)
            if not sniffed:
                reason = "the site returned an HTML page, not an image" if is_html_document(resp.content) else f"not an image ({declared or 'unknown'})"
                errors.append(f"{url}: {reason}")
                continue
            declared = sniffed
        try:
            content, ctype = logo_service.normalize_logo_image(resp.content, declared)
            if ctype not in logo_service.RASTER_CONTENT_TYPES:
                errors.append(f"{url}: unsupported type {ctype or declared}")
                continue
            phash, width, height = logo_service.compute_phash(content)
        except ValueError as exc:
            errors.append(f"{url}: {exc}")
            continue
        # dedup by sha256: skip images we already store so a fetch can discover a different/new logo
        sha = hashlib.sha256(content).hexdigest()
        existing = (await session.execute(select(BrandLogo).where(BrandLogo.company_id == company_id, BrandLogo.sha256 == sha))).scalar_one_or_none()
        if existing is not None:
            # Already stored; remember it and try the next candidate for a new logo.
            already_stored = existing
            already_stored_url = url
            continue
        sha2, uri = write_artifact(content)
        sha = sha2
        filename = logo_service.filename_for_content_type(urlsplit(url).path.rsplit("/", 1)[-1] or "logo", ctype)
        logo = BrandLogo(
            tenant_id=company.tenant_id, company_id=company.id, filename=filename, content_type=ctype,
            sha256=sha, phash=phash, width=width, height=height, storage_uri=uri, uploaded_by=auth.id,
        )
        session.add(logo)
        await save_evidence(
            session, tenant_id=company.tenant_id, company_id=company.id, investigation_id=None, kind="brand_logo_original",
            content=content, content_type=ctype, source=f"fetched logo: {url}", discovery_method="authorized automatic logo fetch from company website",
            asset=company.primary_domain, meta={"url": url, "phash": phash, "sha256": sha, "fetched_by": auth.username},
        )
        session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="brand.logo_fetched", resource_type="company", resource_id=str(company.id), details={"url": url, "sha256": sha}))
        await session.flush()
        item = {**row(logo, exclude=("storage_uri",)), "image_url": f"/api/brand/logos/{logo.id}/image", "source_url": url}
        added.append(item)
        if len(added) >= 4:
            break
    if added:
        first = added[0]
        return {**first, "added": added, "note": f"Fetched {len(added)} logo image(s) from the company website."}
    if already_stored is not None:
        return {**row(already_stored, exclude=("storage_uri",)), "image_url": f"/api/brand/logos/{already_stored.id}/image", "source_url": already_stored_url, "added": [], "note": "Logo already stored."}
    raise HTTPException(status_code=404, detail="Could not download a usable logo image. " + ("; ".join(errors[:5]) if errors else ""))


@router.post("/companies/{company_id}/brand/logo-scan")
async def scan_for_logo_matches(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    if not auth.can("brand.manage"):
        raise HTTPException(status_code=403, detail="You do not have permission to run logo fraud detection.")
    company = await _company(session, company_id)
    logos = (await session.execute(select(BrandLogo).where(BrandLogo.company_id == company_id).order_by(BrandLogo.created_at.desc()))).scalars().all()
    if not logos:
        raise HTTPException(status_code=400, detail="Upload at least one official company logo before scanning.")
    candidates = (await session.execute(select(ImpersonationCandidate).where(ImpersonationCandidate.company_id == company_id, ImpersonationCandidate.state != "Rejected").order_by(ImpersonationCandidate.similarity_score.desc()))).scalars().all()
    candidates = [c for c in candidates if c.page_url or (c.dns or {}).get("a")]
    candidates = candidates[:8]
    if not candidates:
        raise HTTPException(status_code=400, detail="No resolved brand impersonation candidates are available to scan. Run an active-scope brand investigation first.")

    # Replace automated matches, preserving analyst-verified or rejected decisions.
    await session.execute(delete(LogoMatch).where(LogoMatch.company_id == company_id, LogoMatch.state.in_(["Candidate", "Observed", "Corroborated"])))
    matches_found: list[dict[str, Any]] = []
    errors: list[str] = []
    pages_scanned = 0
    images_scanned = 0
    for cand in candidates:
        page_url = cand.page_url or f"https://{cand.candidate_domain}/"
        try:
            page = await safe_request(page_url, timeout=10, max_bytes=500_000)
        except (FetchError, UnsafeTargetError) as exc:
            errors.append(f"{cand.candidate_domain}: {exc.__class__.__name__}")
            continue
        pages_scanned += 1
        soup = BeautifulSoup(page.content[:500_000], "html.parser")
        img_urls: list[str] = []
        for tag in soup.find_all("img", src=True)[:20]:
            absu = _absolute_image(page.final_url, str(tag["src"]))
            if absu and absu not in img_urls:
                img_urls.append(absu)
        for meta in soup.find_all("meta", property="og:image")[:2]:
            absu = _absolute_image(page.final_url, str(meta.get("content") or ""))
            if absu and absu not in img_urls:
                img_urls.append(absu)
        for img_url in img_urls[:4]:
            try:
                img_resp = await safe_request(img_url, timeout=10, max_bytes=2_000_000)
            except (FetchError, UnsafeTargetError):
                continue
            if img_resp.status_code != 200:
                continue
            declared = (img_resp.headers.get("content-type") or "").split(";")[0].strip().lower()
            if not declared.startswith("image/"):
                declared = logo_service.sniff_image_type(img_resp.content) or ""
            if not declared.startswith("image/"):
                continue
            try:
                content, ctype = logo_service.normalize_logo_image(img_resp.content, declared)
                if ctype not in logo_service.RASTER_CONTENT_TYPES:
                    continue
                phash, width, height = logo_service.compute_phash(content)
            except ValueError:
                continue
            images_scanned += 1
            for logo in logos:
                dist, sim = logo_service.hash_similarity(logo.phash, phash)
                if sim < 0.8:
                    continue
                state = "Corroborated" if (sim >= 0.92 and cand.state == "Corroborated") else "Candidate"
                ev = await save_evidence(
                    session, tenant_id=company.tenant_id, company_id=company.id, investigation_id=cand.investigation_id,
                    kind="brand_logo_candidate_image", content=content, content_type=ctype,
                    source=page_url, discovery_method="authorized public-page image scan and perceptual hash comparison",
                    asset=cand.candidate_domain, meta={"image_url": img_url, "phash": phash, "similarity": sim, "logo_id": str(logo.id)},
                )
                match = LogoMatch(
                    tenant_id=company.tenant_id, company_id=company.id, logo_id=logo.id, candidate_id=cand.id,
                    image_url=img_url[:900], source_url=page_url[:900], phash=phash, hamming_distance=dist, similarity=sim,
                    state=state, evidence={"evidence_id": str(ev.id), "content_type": ctype, "width": width, "height": height, "page_title": (cand.title or "")[:300], "distance_bits": 64},
                    detection_source="pHash (64-bit DCT perceptual hash), authorized candidate page scan",
                )
                session.add(match)
                await session.flush()
                if state == "Corroborated":
                    session.add(ThreatEvent(tenant_id=company.tenant_id, company_id=company.id, event_type="logo_fraud_corroborated", title=f"Corroborated logo misuse candidate on {cand.candidate_domain}", description=f"An image on {page_url} has {sim:.0%} perceptual-hash similarity to an official logo uploaded by the company. Image similarity alone does not prove counterfeiting; analyst verification is required.", severity="high", source="DWI Logo Fraud Detector", occurred_at=datetime.now(timezone.utc), meta={"candidate_domain": cand.candidate_domain, "image_url": img_url, "similarity": sim, "logo_id": str(logo.id)}))
                matches_found.append({"id": str(match.id), "candidate_domain": cand.candidate_domain, "image_url": f"/api/logo-matches/{match.id}/image", "source_url": page_url, "original_image_url": img_url, "similarity": sim, "hamming_distance": dist, "state": state, "logo_id": str(logo.id), "page_title": cand.title})
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="brand.logo_scan", resource_type="company", resource_id=str(company_id), details={"pages_scanned": pages_scanned, "images_scanned": images_scanned, "matches": len(matches_found)}))
    await session.flush()
    return {"matches": matches_found, "pages_scanned": pages_scanned, "images_scanned": images_scanned, "errors": errors[:20], "note": "Only images on discovered candidate pages are scanned. Similarity is not proof of counterfeiting; review each match before verifying."}



async def _vision_web_detection(api_key: str, image_bytes: bytes) -> list[dict[str, Any]]:
    """Return image candidates from Google Cloud Vision Web Detection when an API key is set."""
    import base64

    import httpx

    b64 = base64.b64encode(image_bytes).decode("ascii")
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(
            f"https://vision.googleapis.com/v1/images:annotate?key={api_key}",
            json={"requests": [{"image": {"content": b64}, "features": [{"type": "WEB_DETECTION", "maxResults": 50}]}]},
        )
    r.raise_for_status()
    payload = r.json()
    wd = ((payload.get("responses") or [{}])[0] or {}).get("webDetection") or {}
    items: list[dict[str, Any]] = []
    for img in (wd.get("fullMatchingImages") or []) + (wd.get("partialMatchingImages") or []) + (wd.get("visuallySimilarImages") or []):
        u = (img or {}).get("url")
        if u:
            items.append({"image_url": u, "source_url": u, "page_title": "", "source": "Google Cloud Vision Web Detection", "query": ""})
    for page in wd.get("pagesWithMatchingImages") or []:
        page_url = (page or {}).get("url")
        title = (page or {}).get("pageTitle") or ""
        for img in (page.get("fullMatchingImages") or []) + (page.get("partialMatchingImages") or []):
            u = (img or {}).get("url")
            if u:
                items.append({"image_url": u, "source_url": page_url or u, "page_title": title, "source": "Google Cloud Vision Web Detection", "query": ""})
    return items


@router.post("/companies/{company_id}/brand/logo-web-search")
async def search_web_for_logo_matches(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    """Find copies of official logos in use on the surface web (public image search engines and optional Vision API)."""
    if not auth.can("brand.manage"):
        raise HTTPException(status_code=403, detail="You do not have permission to run logo fraud detection.")
    company = await _company(session, company_id)
    logos = (await session.execute(select(BrandLogo).where(BrandLogo.company_id == company_id).order_by(BrandLogo.created_at.desc()))).scalars().all()
    if not logos:
        raise HTTPException(status_code=400, detail="Upload at least one official company logo before searching.")

    import hashlib

    profile = (await session.execute(select(BrandProfile).where(BrandProfile.company_id == company_id))).scalar_one_or_none()
    aliases = [a.alias for a in (await session.execute(select(BrandAlias).where(BrandAlias.company_id == company_id))).scalars().all()]
    if profile and profile.brand_names:
        aliases.extend(profile.brand_names)
    queries = build_logo_queries(company.name, company.primary_domain, aliases)
    official_hosts = {company.primary_domain.lower().removeprefix("www.")}
    for u in (profile.authorized_urls if profile and profile.authorized_urls else []):
        host = (urlsplit(u if "://" in u else f"https://{u}").hostname or "").lower().removeprefix("www.")
        if host:
            official_hosts.add(host)

    errors: list[str] = []
    discovered: list[dict[str, Any]] = []
    if queries:
        searxng_base = await resolve_base_url(session)
        web_items, web_errors = await search_surface_web_images(queries, searxng_base_url=searxng_base)
        discovered.extend(web_items)
        errors.extend(web_errors)
    else:
        errors.append("No brand name or domain label is available for a surface-web query.")
    sources_used = sorted({str(item.get("source") or "Surface web") for item in discovered})

    api_key = get_settings().google_vision_api_key
    if api_key:
        for logo in logos:
            try:
                data = read_artifact(logo.storage_uri)
            except Exception:
                errors.append(f"logo {logo.id}: artifact could not be read")
                continue
            try:
                discovered.extend(await _vision_web_detection(api_key, data))
                sources_used.append("Google Cloud Vision Web Detection")
            except Exception as exc:
                errors.append(f"Vision API call failed: {exc.__class__.__name__}")
        sources_used = sorted(set(sources_used))

    # Deduplicate by image URL, preferring a real page URL over a direct image URL.
    by_url: dict[str, dict[str, Any]] = {}
    for item in discovered:
        img_url = str(item.get("image_url") or "")[:900]
        if not img_url.startswith(("http://", "https://")):
            continue
        prev = by_url.get(img_url)
        if prev is None or (prev.get("source_url") == img_url and item.get("source_url") != img_url):
            by_url[img_url] = {**item, "image_url": img_url, "source_url": str(item.get("source_url") or img_url)[:900]}
    discovered = list(by_url.values())

    # Replace earlier automated matches, preserving analyst-verified or rejected decisions.
    await session.execute(
        delete(LogoMatch).where(
            LogoMatch.company_id == company_id,
            LogoMatch.state.in_(["Candidate", "Observed", "Corroborated"]),
            LogoMatch.candidate_id.is_(None),
        )
    )
    matches_found: list[dict[str, Any]] = []
    images_scanned = 0
    for item in discovered[:100]:
        img_url = item["image_url"]
        try:
            img_resp = await safe_request(img_url, timeout=12, max_bytes=2_000_000)
        except (FetchError, UnsafeTargetError):
            continue
        if img_resp.status_code != 200 or len(img_resp.content) < 32:
            continue
        ctype = (img_resp.headers.get("content-type") or "").split(";")[0].strip().lower()
        ok, fmt = logo_service.is_image_bytes(img_resp.content)
        if not ok or fmt == "svg":
            continue
        if not ctype.startswith("image/") or ctype == "image/svg+xml":
            ctype = {"png": "image/png", "jpeg": "image/jpeg", "webp": "image/webp", "gif": "image/gif", "bmp": "image/bmp"}.get(fmt or "", "image/png")
        try:
            phash, width, height = logo_service.compute_phash(img_resp.content)
        except ValueError:
            continue
        images_scanned += 1
        page_url = item.get("source_url") or img_url
        page_host = (urlsplit(page_url).hostname or "").lower().removeprefix("www.")
        is_official_host = any(page_host == h or page_host.endswith("." + h) for h in official_hosts)
        for logo in logos:
            dist, sim = logo_service.hash_similarity(logo.phash, phash)
            if sim < 0.7:
                continue
            existing = (await session.execute(select(LogoMatch).where(LogoMatch.company_id == company_id, LogoMatch.image_url == img_url, LogoMatch.logo_id == logo.id, LogoMatch.candidate_id.is_(None)))).scalar_one_or_none()
            if existing is not None:
                continue
            source_name = str(item.get("source") or "Surface web")
            discovery_method = f"{source_name} image search and 64-bit pHash comparison"
            ev = await save_evidence(
                session, tenant_id=company.tenant_id, company_id=company.id, investigation_id=None,
                kind="brand_logo_candidate_image", content=img_resp.content, content_type=ctype,
                source=page_url, discovery_method=discovery_method,
                asset=page_host or company.primary_domain,
                meta={"image_url": img_url, "phash": phash, "similarity": sim, "logo_id": str(logo.id), "page_title": item.get("page_title"), "page_host": page_host, "official_host": is_official_host, "query": item.get("query")},
            )
            state = "Candidate" if is_official_host or sim < 0.92 else "Corroborated"
            detection_source = "Google Cloud Vision Web Detection" if source_name.startswith("Google") else f"Surface web image search ({source_name})"
            match = LogoMatch(
                tenant_id=company.tenant_id, company_id=company.id, logo_id=logo.id, candidate_id=None,
                image_url=img_url, source_url=page_url[:900], phash=phash,
                hamming_distance=dist, similarity=sim, state=state,
                evidence={
                    "evidence_id": str(ev.id), "content_type": ctype, "width": width, "height": height,
                    "page_title": (item.get("page_title") or "")[:300], "distance_bits": 64,
                    "page_host": page_host, "official_host": is_official_host,
                    "search_source": source_name, "query": item.get("query") or "",
                },
                detection_source=detection_source,
            )
            session.add(match)
            await session.flush()
            matches_found.append({
                "id": str(match.id), "image_url": f"/api/logo-matches/{match.id}/image", "original_image_url": img_url,
                "source_url": page_url, "page_host": page_host, "official_host": is_official_host,
                "similarity": sim, "hamming_distance": dist, "state": state, "logo_id": str(logo.id),
                "page_title": item.get("page_title"), "detection_source": detection_source,
            })
    session.add(AuditLog(
        tenant_id=company.tenant_id, user_id=auth.id, action="brand.logo_web_search", resource_type="company", resource_id=str(company_id),
        details={"queries": queries, "sources": sources_used, "discovered": len(discovered), "images_scanned": images_scanned, "matches": len(matches_found)},
    ))
    await session.flush()
    return {
        "matches": matches_found, "discovered": len(discovered), "images_scanned": images_scanned,
        "queries": queries, "sources": sources_used, "errors": errors[:20],
        "note": "Surface-web image search finds publicly indexed pages and images where the logo appears. Images are compared by 64-bit perceptual hash (similarity 70% or higher). Copies on official hosts are marked as official-site use. Similarity is not proof of counterfeiting; review each match.",
    }


@router.get("/logo-matches/{match_id}/image")
async def logo_match_image(match_id: uuid.UUID, session: Db, auth: CurrentAuth):
    match = await session.get(LogoMatch, match_id)
    if not match:
        raise HTTPException(status_code=404, detail="Logo match not found.")
    ev_id = (match.evidence or {}).get("evidence_id")
    if not ev_id:
        raise HTTPException(status_code=404, detail="Evidence image is not available.")
    ev = await session.get(Evidence, uuid.UUID(ev_id))
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence image is not available.")
    try:
        data = read_artifact(ev.storage_uri)
    except Exception:
        raise HTTPException(status_code=500, detail="Evidence image could not be read.")
    ctype = (match.evidence or {}).get("content_type") or ev.content_type
    return Response(content=data, media_type=ctype, headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "private, max-age=60"})


@router.patch("/brand/candidates/{candidate_id}")
async def verify_candidate(candidate_id: uuid.UUID, body: StateIn, session: Db, auth: CurrentAuth):
    if not auth.can("brand.verify"):
        raise HTTPException(status_code=403, detail="You do not have permission to verify brand findings.")
    if body.state not in CANDIDATE_STATES:
        raise HTTPException(status_code=422, detail="State must be one of: " + ", ".join(sorted(CANDIDATE_STATES)))
    cand = await session.get(ImpersonationCandidate, candidate_id)
    if not cand:
        raise HTTPException(status_code=404, detail="Candidate not found.")
    old = cand.state
    cand.state = body.state
    if body.notes is not None:
        cand.notes = body.notes
    if body.state in ("Verified impersonation", "Rejected"):
        cand.verified_by = auth.id
        cand.verified_at = datetime.now(timezone.utc)
    session.add(AuditLog(tenant_id=cand.tenant_id, user_id=auth.id, action="brand.candidate_state_changed", resource_type="impersonation_candidate", resource_id=str(cand.id), details={"from": old, "to": body.state}))
    await session.flush()
    return row(cand)


@router.patch("/logo-matches/{match_id}")
async def verify_logo_match(match_id: uuid.UUID, body: StateIn, session: Db, auth: CurrentAuth):
    if not auth.can("brand.verify"):
        raise HTTPException(status_code=403, detail="You do not have permission to verify brand findings.")
    if body.state not in LOGO_STATES:
        raise HTTPException(status_code=422, detail="State must be one of: " + ", ".join(sorted(LOGO_STATES)))
    match = await session.get(LogoMatch, match_id)
    if not match:
        raise HTTPException(status_code=404, detail="Logo match not found.")
    old = match.state
    match.state = body.state
    match.evidence = {**(match.evidence or {}), **({"analyst_notes": body.notes} if body.notes is not None else {})}
    if body.state in ("Verified", "Rejected"):
        match.verified_by = auth.id
        match.verified_at = datetime.now(timezone.utc)
    session.add(AuditLog(tenant_id=match.tenant_id, user_id=auth.id, action="brand.logo_match_state_changed", resource_type="logo_match", resource_id=str(match.id), details={"from": old, "to": body.state}))
    await session.flush()
    return row(match)


@router.patch("/impersonation-results/{result_id}")
async def verify_impersonation_result(result_id: uuid.UUID, body: StateIn, session: Db, auth: CurrentAuth):
    if not auth.can("brand.verify"):
        raise HTTPException(status_code=403, detail="You do not have permission to verify brand findings.")
    if body.state not in RESULT_STATES:
        raise HTTPException(status_code=422, detail="State must be one of: " + ", ".join(sorted(RESULT_STATES)))
    item = await session.get(ImpersonationResult, result_id)
    if not item:
        raise HTTPException(status_code=404, detail="Impersonation search result not found.")
    old = item.verification_state
    item.verification_state = body.state
    if body.notes is not None:
        item.meta = {**(item.meta or {}), "analyst_notes": body.notes}
    if body.state in ("Verified", "Rejected"):
        item.verified_by = auth.id
        item.verified_at = datetime.now(timezone.utc)
    session.add(AuditLog(tenant_id=item.tenant_id, user_id=auth.id, action="brand.impersonation_result_state_changed", resource_type="impersonation_result", resource_id=str(item.id), details={"from": old, "to": body.state}))
    await session.flush()
    return row(item)


@router.post("/companies/{company_id}/brand/impersonation-search")
async def impersonation_search(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    if not auth.can("brand.manage"):
        raise HTTPException(status_code=403, detail="You do not have permission to run impersonation search.")
    company = await _company(session, company_id)
    label = get_site_label(company.primary_domain)
    aliases = [a.alias for a in (await session.execute(select(BrandAlias).where(BrandAlias.company_id == company_id))).scalars().all()]
    brand_terms = list(dict.fromkeys([label, *aliases]))
    gh = await session.get(ApiIntegration, "github")
    gh_creds = effective_credentials("github", gh)
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if gh_creds.get("token"):
        headers["Authorization"] = f"Bearer {gh_creds['token']}"
    results: list[dict[str, Any]] = []
    errors: list[str] = []
    sources_used: set[str] = set()

    # Known official GitHub logins from repository discovery (corroborated by org metadata).
    repos = (await session.execute(select(Repository).where(Repository.company_id == company_id, Repository.provider == "github"))).scalars().all()
    official_logins = {
        str((r.meta or {}).get("org", {}).get("login", "")).lower()
        for r in repos
        if (r.meta or {}).get("official_identity_candidate") and (r.meta or {}).get("org")
    }

    async with httpx.AsyncClient(timeout=12) as client:
        queries = [f'"{label}" in:login', f'{label}-support in:login', f'{label} support in:login,fullname']
        seen_logins: set[str] = set()
        gh_ok = False
        for q in queries:
            try:
                r = await client.get("https://api.github.com/search/users", params={"q": q, "per_page": 12}, headers=headers)
                if r.status_code == 200:
                    gh_ok = True
                    for item in r.json().get("items", []):
                        login = str(item.get("login", ""))
                        low = login.lower()
                        if not login or low in seen_logins:
                            continue
                        seen_logins.add(low)
                        clean = low.replace("-", "").replace("_", "").replace(".", "")
                        base = label.lower().replace("-", "").replace("_", "")
                        dist = levenshtein(clean, base)
                        has_brand = base in clean or any(a.lower().replace(" ", "") in clean for a in brand_terms if len(a) >= 3)
                        suffix_hit = any(s in low for s in IMPERSONATION_SUFFIXES)
                        if low in official_logins and dist == 0:
                            rtype, conf, inds = "identity_match_known_official", 0.8, ["official_org_from_repository_discovery", "exact_login"]
                        elif dist == 0 and low == label.lower():
                            rtype, conf, inds = "possible_official_or_lookalike_account", 0.45, ["exact_brand_login", "ownership_not_verified"]
                        elif has_brand and suffix_hit:
                            rtype, conf, inds = "suspected_lookalike_account", 0.7, ["brand_in_login", "support_or_service_affix"]
                        elif dist <= 2 and has_brand:
                            rtype, conf, inds = "suspected_lookalike_account", 0.55, ["small_login_variation", "brand_in_login"]
                        else:
                            rtype, conf, inds = "public_profile_reference", 0.3, ["search_match"]
                        results.append({
                            "source": "github", "result_type": rtype, "handle_or_name": login,
                            "url": item.get("html_url"), "snippet": f"GitHub {item.get('type', 'User')} account '{login}'. {('Listed as a known official organization from prior repository discovery.' if rtype == 'identity_match_known_official' else 'Ownership has not been verified.')}",
                            "indicators": inds, "confidence": conf, "verification_state": "Corroborated" if rtype == "identity_match_known_official" else "Candidate",
                            "meta": {"avatar_url": item.get("avatar_url"), "score": item.get("score"), "query": q, "type": item.get("type")},
                        })
                elif r.status_code in (403, 429):
                    errors.append(f"GitHub user search rate limited (HTTP {r.status_code}) on query {q}.")
                    break
                else:
                    errors.append(f"GitHub user search returned HTTP {r.status_code}.")
            except httpx.HTTPError as exc:
                errors.append(f"GitHub user search failed: {exc.__class__.__name__}")
                break
        if gh_ok:
            sources_used.add("GitHub public user search")

        # Reddit public search JSON: public mentions, never treated as impersonation by themselves.
        try:
            rr = await client.get(
                "https://www.reddit.com/search.json",
                params={"q": f'"{company.primary_domain}"', "limit": 15, "sort": "new", "t": "year"},
                headers={"User-Agent": USER_AGENT},
            )
            if rr.status_code == 200:
                sources_used.add("Reddit public search")
                seen_urls: set[str] = set()
                for child in rr.json().get("data", {}).get("children", [])[:15]:
                    d = child.get("data", {})
                    permalink = d.get("permalink")
                    url = f"https://www.reddit.com{permalink}" if permalink else d.get("url")
                    if not url or url in seen_urls:
                        continue
                    seen_urls.add(url)
                    title = str(d.get("title") or "")[:300]
                    selftext = " ".join(str(d.get("selftext") or "").split())[:300]
                    scam_words = [w for w in ("scam", "fake", "phishing", "impersonat", "fraud") if w in (title + " " + selftext).lower()]
                    results.append({
                        "source": "reddit", "result_type": "suspected_scam_mention" if scam_words else "public_mention",
                        "handle_or_name": f"u/{d.get('author', 'unknown')} in {d.get('subreddit_name_prefixed', 'Reddit')}",
                        "url": url, "snippet": (title + (f" — {selftext}" if selftext else ""))[:500],
                        "indicators": (["scam_or_phishing_language"] if scam_words else []) + ["public_mention", "no_identity_claim"],
                        "confidence": 0.5 if scam_words else 0.25, "verification_state": "Candidate",
                        "meta": {"subreddit": d.get("subreddit_name_prefixed"), "author": d.get("author"), "created_utc": d.get("created_utc"), "score": d.get("score"), "num_comments": d.get("num_comments")},
                    })
            elif rr.status_code in (403, 429):
                errors.append(f"Reddit public search refused the request (HTTP {rr.status_code}).")
            else:
                errors.append(f"Reddit public search returned HTTP {rr.status_code}.")
        except (httpx.HTTPError, ValueError) as exc:
            errors.append(f"Reddit public search failed: {exc.__class__.__name__}")

    await session.execute(delete(ImpersonationResult).where(ImpersonationResult.company_id == company_id, ImpersonationResult.source.in_(["github", "reddit"])))
    observed = datetime.now(timezone.utc)
    saved = []
    for item in results:
        row_obj = ImpersonationResult(tenant_id=company.tenant_id, company_id=company_id, observed_at=observed, **item)
        session.add(row_obj)
        await session.flush()
        saved.append(row_obj)
    if not sources_used and not errors:
        errors.append("No public-source search completed.")
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="brand.impersonation_search", resource_type="company", resource_id=str(company_id), details={"sources": sorted(sources_used), "results": len(saved)}))
    await session.flush()
    return {
        "results": rows(saved), "sources": sorted(sources_used), "errors": errors[:10],
        "note": "Identity matches are separated from suspected impersonation. A name or handle similarity is not proof of criminal activity or ownership. Public mentions are unverified context.",
    }
