from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from ..db import privileged_session
from ..deps import AuthContext, Db, client_ip, CurrentAuth
from ..models import (
    ApiIntegration,
    AuditLog,
    BrandAlias,
    CollectionJob,
    CollectionWorker,
    Company,
    CrawledPage,
    DarkwebEntity,
    DarkwebFinding,
    IngestionEvent,
    InvestigationJob,
    OnionService,
    ProviderStatus,
    ThreatEvent,
)
from ..security import constant_time_compare
from ..services.brand_similarity import levenshtein, skeleton
from ..services.domain import get_site_label
from ..services.evidence import save_evidence
from ..services.providers import effective_credentials
from ..services.rate_limit import SlidingWindowLimiter
from .serializers import row, rows

router = APIRouter(prefix="/api", tags=["darkweb"])
ingest_limiter = SlidingWindowLimiter(limit=240, window_seconds=60)
ONION_RE = re.compile(r"\b([a-z2-7]{16}|[a-z2-7]{56})\.onion\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s<>\"']{4,300}", re.IGNORECASE)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CRED_TERMS = ("password", "passwords", "credentials", "combo", "combolist", "logs", "hashes", "cookie", "session", "login")
LEAK_TERMS = ("leak", "leaked", "dump", "breach", "database", "exfiltrat")
MARKET_TERMS = ("selling", "for sale", "marketplace", "escrow", "price", "vendor", "listing")
FORUM_TERMS = ("forum", "thread", "post", "discussion", "board")


class DarkwebPayload(BaseModel):
    worker_id: str | None = Field(default=None, max_length=120)
    company_id: str | None = None
    company_domain: str | None = Field(default=None, max_length=255)
    collected_at: datetime
    url: str | None = Field(default=None, max_length=2000)
    onion_address: str | None = Field(default=None, max_length=120)
    title: str | None = Field(default=None, max_length=400)
    content: str = Field(min_length=1, max_length=500_000)
    classification: str | None = Field(default=None, max_length=60)
    keywords: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)
    threat_actors: list[str] = Field(default_factory=list)
    marketplaces: list[str] = Field(default_factory=list)
    job_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


async def _collector_secret(session) -> str | None:
    integration = await session.get(ApiIntegration, "darkweb_collector")
    creds = effective_credentials("darkweb_collector", integration)
    return creds.get("ingest_token") or None


def _signature(secret: str, timestamp: str, raw_body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), timestamp.encode("utf-8") + b"." + raw_body, hashlib.sha256).hexdigest()


async def _verify_worker_request(session, request: Request, raw_body: bytes) -> tuple[str, str | None]:
    """Return (worker_id, error_detail). Raises HTTPException on auth failure."""
    secret = await _collector_secret(session)
    if not secret:
        raise HTTPException(status_code=503, detail="No Dark Web intelligence collector is configured. A Super Admin must set the collector signing token in Settings > Integrations.")
    worker_id = (request.headers.get("x-dwi-worker-id") or "").strip()[:120]
    timestamp = (request.headers.get("x-dwi-timestamp") or "").strip()
    signature = (request.headers.get("x-dwi-signature") or "").strip().lower()
    if not worker_id or not timestamp or not signature:
        raise HTTPException(status_code=401, detail="Missing worker authentication headers (X-DWI-Worker-Id, X-DWI-Timestamp, X-DWI-Signature).")
    try:
        ts = int(timestamp)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid X-DWI-Timestamp.")
    if abs(time.time() - ts) > 300:
        raise HTTPException(status_code=401, detail="Stale request timestamp. Signatures are valid for 5 minutes.")
    expected = _signature(secret, timestamp, raw_body)
    if not constant_time_compare(expected, signature):
        raise HTTPException(status_code=401, detail="Invalid worker signature.")
    return worker_id, None


def _extract_onion(value: str | None) -> str | None:
    if not value:
        return None
    m = ONION_RE.search(value)
    return f"{m.group(1).lower()}.onion" if m else None


def _classify(payload: DarkwebPayload, text_lower: str, domain_present: bool) -> tuple[str, bool]:
    low = text_lower
    classification = (payload.classification or "").strip().lower().replace(" ", "_")[:60]
    has_cred = any(t in low for t in CRED_TERMS) and (domain_present or "@" in low or "email" in low)
    if not classification:
        if has_cred:
            classification = "credential_exposure"
        elif any(t in low for t in LEAK_TERMS):
            classification = "data_leak"
        elif any(t in low for t in MARKET_TERMS):
            classification = "marketplace_listing"
        elif any(t in low for t in FORUM_TERMS):
            classification = "forum_mention"
        else:
            classification = "mention"
    credential_exposure = has_cred or classification in ("credential_exposure", "combolist", "logs", "credentials")
    return classification, credential_exposure


def _extract_entities(text: str, payload_iocs: list[str]) -> list[tuple[str, str]]:
    found: dict[tuple[str, str], None] = {}
    for m in EMAIL_RE.findall(text)[:25]:
        found[("email", m.lower()[:320])] = None
    for m in ONION_RE.findall(text)[:10]:
        found[("onion", f"{m.lower()}.onion")] = None
    for m in CVE_RE.findall(text)[:10]:
        found[("cve", m.upper())] = None
    for m in URL_RE.findall(text)[:15]:
        found[("url", m[:500])] = None
    for m in IP_RE.findall(text)[:15]:
        try:
            ipaddress.ip_address(m)
            found[("ip", m)] = None
        except ValueError:
            pass
    for ioc in payload_iocs[:25]:
        clean = str(ioc).strip()
        if clean:
            found[("ioc", clean[:500])] = None
    return list(found.keys())


@router.post("/ingest/darkweb/heartbeat")
async def darkweb_heartbeat(request: Request):
    raw_body = await request.body()
    if len(raw_body) > 32_000:
        raise HTTPException(status_code=413, detail="Heartbeat payload is too large.")
    async with privileged_session() as session:
        worker_id, _ = await _verify_worker_request(session, request, raw_body)
        try:
            data = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
        except (ValueError, UnicodeDecodeError):
            raise HTTPException(status_code=422, detail="Heartbeat body must be JSON.")
        now = datetime.now(timezone.utc)
        worker = (await session.execute(select(CollectionWorker).where(CollectionWorker.worker_id == worker_id))).scalar_one_or_none()
        if worker is None:
            worker = CollectionWorker(worker_id=worker_id, name=str(data.get("name") or worker_id)[:200], status="online", last_heartbeat_at=now)
            session.add(worker)
        worker.status = "online"
        worker.last_heartbeat_at = now
        if data.get("version"):
            worker.version = str(data.get("version"))[:60]
        if isinstance(data.get("capabilities"), list):
            worker.capabilities = [str(c)[:80] for c in data["capabilities"][:20]]
        worker.meta = {"last_ip": client_ip(request)}
        status = await session.get(ProviderStatus, "darkweb_collector")
        if status is None:
            status = ProviderStatus(provider="darkweb_collector")
            session.add(status)
        status.status = "connected"
        status.last_tested_at = now
        status.last_success_at = now
        status.last_error = None
        status.details = {"workers_online": 1, "last_worker": worker_id}
        return {"ok": True, "server_time": now.isoformat(), "worker_id": worker_id}


@router.post("/ingest/darkweb")
async def darkweb_ingest(request: Request):
    raw_body = await request.body()
    if len(raw_body) > 1_500_000:
        raise HTTPException(status_code=413, detail="Payload exceeds 1.5 MB.")
    ip = client_ip(request) or "unknown"
    allowed, retry_after = ingest_limiter.allow(f"ingest:{ip}")
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many ingestion requests.", headers={"Retry-After": str(retry_after)})
    async with privileged_session() as session:
        worker_id, _ = await _verify_worker_request(session, request, raw_body)
        try:
            payload = DarkwebPayload.model_validate_json(raw_body)
        except ValidationError:
            raise HTTPException(status_code=422, detail="Payload does not match the DWI Dark Web ingestion schema.")
        if payload.worker_id and payload.worker_id != worker_id:
            raise HTTPException(status_code=422, detail="worker_id in payload must match X-DWI-Worker-Id.")
        # Resolve the tenant-scoped company.
        company = None
        if payload.company_id:
            try:
                company = await session.get(Company, uuid.UUID(payload.company_id))
            except ValueError:
                raise HTTPException(status_code=422, detail="company_id must be a UUID.")
        if company is None and payload.company_domain:
            from ..services.domain import DomainValidationError, normalize_domain

            try:
                domain = normalize_domain(payload.company_domain)
            except DomainValidationError as exc:
                raise HTTPException(status_code=422, detail=str(exc))
            matches = (await session.execute(select(Company).where(Company.primary_domain == domain))).scalars().all()
            if len(matches) > 1:
                raise HTTPException(status_code=409, detail="Multiple companies share this domain. Send company_id in the payload.")
            company = matches[0] if matches else None
        if company is None:
            raise HTTPException(status_code=404, detail="No company matches the supplied company_id or company_domain.")

        replay_key = (request.headers.get("x-dwi-idempotency-key") or "").strip()[:160] or hashlib.sha256(raw_body).hexdigest()
        existing_event = (await session.execute(select(IngestionEvent).where(IngestionEvent.replay_key == replay_key))).scalar_one_or_none()
        if existing_event is not None:
            raise HTTPException(status_code=409, detail="Duplicate ingestion request (replay key already processed).")
        now = datetime.now(timezone.utc)
        event = IngestionEvent(tenant_id=company.tenant_id, worker_id=worker_id, replay_key=replay_key, status="received", payload_size=len(raw_body))
        session.add(event)
        try:
            await session.flush()
        except IntegrityError:
            await session.rollback()
            raise HTTPException(status_code=409, detail="Duplicate ingestion request (replay key already processed).")

        content = payload.content.replace("\x00", "")
        content_bytes = content.encode("utf-8", errors="replace")
        content_hash = hashlib.sha256(content_bytes).hexdigest()
        existing_page = (await session.execute(select(CrawledPage).where(CrawledPage.content_hash == content_hash))).scalar_one_or_none()
        if existing_page is not None:
            event.status = "duplicate"
            event.content_hash = content_hash
            existing_finding = (await session.execute(select(DarkwebFinding).where(DarkwebFinding.crawled_page_id == existing_page.id))).scalars().first()
            return {"ok": True, "duplicate": True, "finding_id": str(existing_finding.id) if existing_finding else None, "message": "Content hash already exists. No duplicate was stored."}

        # Worker heartbeat update.
        worker = (await session.execute(select(CollectionWorker).where(CollectionWorker.worker_id == worker_id))).scalar_one_or_none()
        if worker is None:
            worker = CollectionWorker(worker_id=worker_id, name=worker_id, status="online", last_heartbeat_at=now)
            session.add(worker)
        worker.status = "online"
        worker.last_heartbeat_at = now
        worker.meta = {"last_ip": ip, "last_ingest_at": now.isoformat()}

        # Brand terms and relevance scoring.
        aliases = (await session.execute(select(BrandAlias).where(BrandAlias.company_id == company.id))).scalars().all()
        site_label = get_site_label(company.primary_domain)
        brand_terms = list(dict.fromkeys([t.lower() for t in [company.name, company.primary_domain, site_label, *(a.alias for a in aliases)] if t and len(t) >= 3]))
        text_lower = " ".join(content[:200_000].lower().split())
        domain_present = company.primary_domain.lower() in text_lower
        brand_hits = [t for t in brand_terms if re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", text_lower)]
        keyword_terms = [k.lower().strip() for k in payload.keywords if k and len(k.strip()) >= 3][:20]
        keyword_hits = [k for k in keyword_terms if k in text_lower]
        if domain_present:
            relevance = 0.6 + 0.12 * min(2, len(keyword_hits)) + 0.05 * min(2, len(brand_hits))
        elif brand_hits:
            relevance = 0.4 + 0.1 * min(3, len(brand_hits)) + 0.1 * min(2, len(keyword_hits))
        else:
            relevance = min(0.45, 0.12 * len(keyword_hits))
        relevance = round(min(0.99, max(0.05, relevance)), 2)

        classification, credential_exposure = _classify(payload, text_lower, domain_present)
        onion = _extract_onion(payload.onion_address) or _extract_onion(payload.url) or _extract_onion(content[:20000])
        if onion:
            existing_onion = await session.get(OnionService, onion)
            if existing_onion is None:
                session.add(OnionService(onion_address=onion, last_seen=now, status="observed", meta={"first_worker": worker_id}))
            else:
                existing_onion.last_seen = now
            await session.flush()
        entities = _extract_entities(content, payload.iocs)
        confidence = round(min(0.9, 0.5 + (0.2 if relevance >= 0.7 else 0.0) + (0.1 if entities else 0.0) + (0.05 if onion else 0.0)), 2)

        page = CrawledPage(
            tenant_id=company.tenant_id, company_id=company.id, worker_id=worker_id, onion_service_address=onion,
            url=(payload.url or "")[:2000] or None, collected_at=payload.collected_at.astimezone(timezone.utc),
            extracted_text=content[:200_000], content_hash=content_hash, classification=classification,
            relevance_score=relevance, confidence=confidence,
            meta={"title": payload.title, "worker_id": worker_id, "keywords": payload.keywords[:30], "raw_metadata": {k: str(v)[:500] for k, v in list(payload.metadata.items())[:20]}, "source_trust": "untrusted external content"},
        )
        session.add(page)
        await session.flush()
        evidence = await save_evidence(
            session, tenant_id=company.tenant_id, company_id=company.id, investigation_id=None, kind="darkweb_page",
            content={"payload": payload.model_dump(mode="json"), "content_hash": content_hash, "classification": classification, "relevance_score": relevance, "credential_exposure": credential_exposure},
            source=payload.url or onion or f"worker:{worker_id}", discovery_method="signed external collection worker ingestion", asset=company.primary_domain,
            meta={"worker_id": worker_id, "untrusted": True, "content_hash": content_hash},
        )
        title = (payload.title or f"Dark Web page mentioning {company.primary_domain}")[:400]
        summary = " ".join(content[:600].split())
        finding = DarkwebFinding(
            tenant_id=company.tenant_id, company_id=company.id, crawled_page_id=page.id, source_ref=(payload.url or page.url or "")[:400] or None,
            onion_ref=onion, title=title, summary=summary, classification=classification, relevance_score=relevance, confidence=confidence,
            keywords=sorted(set(brand_hits + keyword_hits))[:30], iocs=[f"{k}:{v}" for k, v in entities[:30]],
            credential_exposure=credential_exposure, threat_actor_refs=[str(x)[:120] for x in payload.threat_actors[:20]],
            marketplace_refs=[str(x)[:160] for x in payload.marketplaces[:20]], evidence_id=evidence.id, collected_at=payload.collected_at.astimezone(timezone.utc),
        )
        session.add(finding)
        await session.flush()
        for etype, evalue in entities[:60]:
            session.add(DarkwebEntity(tenant_id=company.tenant_id, company_id=company.id, finding_id=finding.id, entity_type=etype, value=evalue, context=None))
        if relevance >= 0.5:
            session.add(ThreatEvent(
                tenant_id=company.tenant_id, company_id=company.id, event_type="darkweb_finding",
                title=f"Dark Web {classification.replace('_', ' ')}: {title}"[:400],
                description=f"Finding from external collection worker '{worker_id}' with relevance {relevance:.2f} and confidence {confidence:.2f}. Content is untrusted and not evidence of compromise by itself.",
                severity="high" if credential_exposure else "medium", source=f"Dark Web collector ({worker_id})", occurred_at=payload.collected_at.astimezone(timezone.utc),
                meta={"finding_id": str(finding.id), "classification": classification, "credential_exposure": credential_exposure, "relevance_score": relevance},
            ))
        # Collection job tracking.
        cj = None
        if payload.job_id:
            try:
                cj = await session.get(CollectionJob, uuid.UUID(payload.job_id))
            except ValueError:
                cj = None
        if cj is not None:
            cj.status = "completed"
            cj.completed_at = now
            cj.error = None
        else:
            session.add(CollectionJob(tenant_id=company.tenant_id, company_id=company.id, worker_id=worker_id, status="completed", target_keywords=keyword_terms or brand_terms[:5], started_at=payload.collected_at.astimezone(timezone.utc), completed_at=now))
        event.status = "processed"
        event.content_hash = content_hash
        status = await session.get(ProviderStatus, "darkweb_collector")
        if status is not None:
            status.status = "connected"
            status.last_success_at = now
            status.last_error = None
        session.add(AuditLog(tenant_id=company.tenant_id, user_id=None, action="darkweb.finding_ingested", resource_type="darkweb_finding", resource_id=str(finding.id), details={"worker_id": worker_id, "classification": classification, "relevance_score": relevance, "credential_exposure": credential_exposure}))
        return {
            "ok": True, "duplicate": False, "finding_id": str(finding.id), "crawled_page_id": str(page.id),
            "classification": classification, "relevance_score": relevance, "credential_exposure": credential_exposure,
            "confidence": confidence, "entities_extracted": len(entities), "evidence_id": str(evidence.id),
        }


@router.get("/companies/{company_id}/darkweb")
async def company_darkweb(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    company = await session.get(Company, company_id)
    if not company:
        raise HTTPException(status_code=404, detail="Company not found.")
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="darkweb.company_viewed", resource_type="company", resource_id=str(company.id)))
    findings = (await session.execute(select(DarkwebFinding).where(DarkwebFinding.company_id == company.id).order_by(DarkwebFinding.relevance_score.desc(), DarkwebFinding.collected_at.desc()).limit(500))).scalars().all()
    pages = {}
    if findings:
        page_ids = {f.crawled_page_id for f in findings}
        for p in (await session.execute(select(CrawledPage).where(CrawledPage.id.in_(page_ids)))).scalars().all():
            pages[p.id] = p
    ents = (await session.execute(select(DarkwebEntity).where(DarkwebEntity.company_id == company.id).limit(2000))).scalars().all() if findings else []
    ents_by_finding: dict[uuid.UUID, list[dict[str, Any]]] = {}
    for e in ents:
        ents_by_finding.setdefault(e.finding_id, []).append({"entity_type": e.entity_type, "value": e.value})
    finding_out = []
    for f in findings:
        p = pages.get(f.crawled_page_id)
        finding_out.append({**row(f), "excerpt": (p.extracted_text[:1500] if p else ""), "url": p.url if p else None, "worker_id": p.worker_id if p else None, "entities": ents_by_finding.get(f.id, [])})
    # Only onion services referenced by this company's pages.
    onion_addrs = sorted({p.onion_service_address for p in pages.values() if p and p.onion_service_address})
    onions = (await session.execute(select(OnionService).where(OnionService.onion_address.in_(onion_addrs)))).scalars().all() if onion_addrs else []
    jobs = (await session.execute(select(CollectionJob).where(CollectionJob.company_id == company.id).order_by(CollectionJob.created_at.desc()).limit(25))).scalars().all()
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
    workers = (await session.execute(select(CollectionWorker))).scalars().all()
    online = [w for w in workers if w.last_heartbeat_at and w.last_heartbeat_at >= cutoff]
    integration = await session.get(ApiIntegration, "darkweb_collector")
    creds = effective_credentials("darkweb_collector", integration)
    configured = bool(creds.get("ingest_token"))
    connected = bool(online) and configured
    if connected:
        message = "Collector is online." + (" Dark Web findings are shown below." if findings else " No Dark Web findings have been ingested for this company yet.")
    else:
        message = "No Dark Web intelligence collector connected." if not configured else "Collector signing token is configured, but no collection worker has sent a heartbeat in the last 5 minutes."
    await session.flush()
    return {
        "company": {"id": str(company.id), "name": company.name, "primary_domain": company.primary_domain},
        "connected": connected, "configured": configured, "message": message,
        "workers": [{"worker_id": w.worker_id, "name": w.name, "status": "online" if w in online else "offline", "last_heartbeat_at": w.last_heartbeat_at.isoformat() if w.last_heartbeat_at else None, "version": w.version, "capabilities": w.capabilities} for w in workers],
        "findings": finding_out, "onion_services": rows(onions), "jobs": rows(jobs),
        "onboarding": {
            "ingest_endpoint": "/api/ingest/darkweb", "heartbeat_endpoint": "/api/ingest/darkweb/heartbeat",
            "signature_scheme": "HMAC-SHA256(secret, X-DWI-Timestamp + '.' + raw_body), hex encoded in X-DWI-Signature; timestamp valid for 300 seconds.",
            "required_headers": ["X-DWI-Worker-Id", "X-DWI-Timestamp", "X-DWI-Signature", "X-DWI-Idempotency-Key (recommended)"],
            "payload_fields": ["company_id or company_domain", "collected_at (ISO-8601)", "content", "url", "onion_address", "title", "keywords", "iocs", "threat_actors", "marketplaces"],
            "note": "DWI never crawls Tor directly. The external Kali worker must operate within its authorized scope and must not bypass access controls. Content is treated as untrusted.",
        },
        "counts": {"findings": len(finding_out), "credential_exposure_indicators": sum(1 for f in findings if f.credential_exposure), "onion_services": len(onions), "workers_online": len(online)},
    }
