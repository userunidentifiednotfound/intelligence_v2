from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ..deps import AuthContext, Db, CurrentAuth
from ..models import (
    ApiIntegration,
    AuditLog,
    BreachSource,
    CodeLeakEvent,
    CollectionWorker,
    Company,
    IndicatorEnrichment,
    ProviderStatus,
    RepositoryFinding,
    SecretIndicator,
    ThreatIndicator,
)
from ..services.code_leak import run_code_leak_scan
from ..services.ioc import IndicatorError, enrich_indicator, validate_indicator
from ..services.providers import CATEGORY_LABELS, PROVIDERS, PROVIDER_MAP, effective_credentials, provider_public_dict
from .companies import kick_worker  # noqa: F401
from .serializers import row, rows

router = APIRouter(prefix="/api/intelligence", tags=["intelligence"])


class EnrichIn(BaseModel):
    indicator_type: str
    value: str = Field(min_length=1, max_length=2048)
    company_id: str | None = None
    providers: list[str] | None = None


async def _company(session, company_id: uuid.UUID) -> Company:
    company = await session.get(Company, company_id)
    if not company:
        raise HTTPException(status_code=404, detail="Company not found.")
    return company


@router.get("/overview")
async def intelligence_overview(session: Db, auth: CurrentAuth, company_id: uuid.UUID | None = Query(default=None)):
    providers = [await provider_public_dict(session, d) for d in PROVIDERS]
    categories = [
        {"key": key, "label": label, "providers": [p for p in providers if p["category"] == key], "connected": sum(1 for p in providers if p["category"] == key and p["status"] == "connected")}
        for key, label in CATEGORY_LABELS.items()
    ]
    breach_rows = (await session.execute(select(BreachSource).order_by(BreachSource.provider))).scalars().all()
    breach_sources = []
    for b in breach_rows:
        bps = await session.get(ProviderStatus, b.provider)
        breach_sources.append({"provider": b.provider, "name": b.name, "description": b.description, "status": b.status, "is_enabled": b.is_enabled, "last_sync_at": b.last_sync_at.isoformat() if b.last_sync_at else None, "last_error": b.last_error or (bps.last_error if bps else None), "last_tested_at": bps.last_tested_at.isoformat() if bps and bps.last_tested_at else None})
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
    workers = (await session.execute(select(CollectionWorker))).scalars().all()
    online = [w for w in workers if w.last_heartbeat_at and w.last_heartbeat_at >= cutoff]
    dw_integration = await session.get(ApiIntegration, "darkweb_collector")
    dw_creds = effective_credentials("darkweb_collector", dw_integration)
    company_block = None
    if company_id:
        company = await session.get(Company, company_id)
        if not company:
            raise HTTPException(status_code=404, detail="Company not found.")
        from ..models import BreachRecord, DarkwebFinding, RepositoryFinding, SecretIndicator

        company_block = {
            "id": str(company.id), "name": company.name, "primary_domain": company.primary_domain,
            "breach_records": int((await session.execute(select(__import__("sqlalchemy").func.count()).select_from(BreachRecord).where(BreachRecord.company_id == company.id))).scalar() or 0),
            "darkweb_findings": int((await session.execute(select(__import__("sqlalchemy").func.count()).select_from(DarkwebFinding).where(DarkwebFinding.company_id == company.id))).scalar() or 0),
            "secret_indicators": int((await session.execute(select(__import__("sqlalchemy").func.count()).select_from(SecretIndicator).where(SecretIndicator.company_id == company.id))).scalar() or 0),
            "code_findings": int((await session.execute(select(__import__("sqlalchemy").func.count()).select_from(RepositoryFinding).where(RepositoryFinding.company_id == company.id))).scalar() or 0),
        }
    return {
        "providers": providers,
        "categories": categories,
        "summary": {
            "total": len(providers), "connected": sum(1 for p in providers if p["status"] == "connected"),
            "not_configured": sum(1 for p in providers if p["status"] == "not_configured"),
            "untested": sum(1 for p in providers if p["status"] in ("untested", "waiting_for_worker")),
            "error": sum(1 for p in providers if p["status"] == "error"), "unavailable": sum(1 for p in providers if p["status"] == "unavailable"),
            "disabled": sum(1 for p in providers if p["status"] == "disabled"),
        },
        "breach_sources": breach_sources,
        "darkweb": {"configured": bool(dw_creds.get("ingest_token")), "workers_total": len(workers), "workers_online": len(online), "workers": [{"worker_id": w.worker_id, "name": w.name, "status": "online" if w in online else "offline", "last_heartbeat_at": w.last_heartbeat_at.isoformat() if w.last_heartbeat_at else None, "version": w.version, "capabilities": w.capabilities} for w in workers]},
        "company": company_block,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/enrich")
async def enrich_ioc(body: EnrichIn, session: Db, auth: CurrentAuth):
    if not auth.can("intelligence.enrich"):
        raise HTTPException(status_code=403, detail="You do not have permission to enrich indicators.")
    try:
        itype, value = validate_indicator(body.indicator_type, body.value)
    except IndicatorError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    effective_tenant = auth.tenant_id
    company = None
    if body.company_id:
        try:
            cid = uuid.UUID(body.company_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid company id.")
        company = await _company(session, cid)
        effective_tenant = company.tenant_id
    if body.providers:
        unknown = [p for p in body.providers if p not in ("virustotal", "abuseipdb", "alienvault_otx", "greynoise", "nvd")]
        if unknown:
            raise HTTPException(status_code=422, detail="Unknown enrichment provider(s): " + ", ".join(unknown))
    indicator = (
        await session.execute(select(ThreatIndicator).where(ThreatIndicator.tenant_id == effective_tenant, ThreatIndicator.type == itype, ThreatIndicator.value == value))
    ).scalar_one_or_none()
    if indicator is None:
        indicator = ThreatIndicator(tenant_id=effective_tenant, type=itype, value=value, created_by=auth.id)
        session.add(indicator)
        await session.flush()
    else:
        indicator.last_seen = datetime.now(timezone.utc)
    enrichments = await enrich_indicator(session, indicator, body.providers)
    session.add(AuditLog(tenant_id=effective_tenant, user_id=auth.id, action="intelligence.ioc_enriched", resource_type="threat_indicator", resource_id=str(indicator.id), details={"type": itype, "providers": [e.provider for e in enrichments], "company_id": str(company.id) if company else None}))
    await session.flush()
    prov_meta = {p: {"display_name": PROVIDER_MAP[p].display_name, "category": PROVIDER_MAP[p].category} for p in set(e.provider for e in enrichments)}
    return {
        "indicator": row(indicator),
        "enrichments": [{**row(e), "display_name": prov_meta.get(e.provider, {}).get("display_name", e.provider)} for e in enrichments],
        "note": "Provider results are stored separately and are not merged into a single conclusion. Conflicting provider signals remain visible. Provider risk signals are shown only when the provider returned them.",
    }


@router.get("/indicators")
async def list_indicators(session: Db, auth: CurrentAuth, company_id: uuid.UUID | None = Query(default=None), limit: int = Query(default=50, ge=1, le=200)):
    effective_tenant = auth.tenant_id
    if company_id:
        company = await _company(session, company_id)
        effective_tenant = company.tenant_id
    indicators = (await session.execute(select(ThreatIndicator).where(ThreatIndicator.tenant_id == effective_tenant).order_by(ThreatIndicator.last_seen.desc()).limit(limit))).scalars().all()
    out = []
    for ind in indicators:
        enrich = (await session.execute(select(IndicatorEnrichment).where(IndicatorEnrichment.indicator_id == ind.id).order_by(IndicatorEnrichment.fetched_at.desc()).limit(30))).scalars().all()
        latest: dict[str, IndicatorEnrichment] = {}
        for e in enrich:
            if e.provider not in latest:
                latest[e.provider] = e
        out.append({**row(ind), "enrichments": [{**row(e), "display_name": PROVIDER_MAP[e.provider].display_name if e.provider in PROVIDER_MAP else e.provider} for e in latest.values()]})
    return {"indicators": out}


@router.post("/companies/{company_id}/code-leak/scan")
async def code_leak_scan(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    if not auth.can("codeleak.scan"):
        raise HTTPException(status_code=403, detail="You do not have permission to run code leak scans.")
    company = await _company(session, company_id)
    gh = await session.get(ApiIntegration, "github")
    creds = effective_credentials("github", gh)
    try:
        result = await run_code_leak_scan(session, company, creds)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="intelligence.code_leak_scan", resource_type="company", resource_id=str(company.id), details={"files_inspected": result.get("files_inspected"), "domain_findings": result.get("domain_findings"), "secret_indicators": result.get("secret_indicators")}))
    await session.flush()
    return result


@router.get("/companies/{company_id}/code-leak")
async def code_leak_view(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    company = await _company(session, company_id)
    gh = await session.get(ApiIntegration, "github")
    creds = effective_credentials("github", gh)
    findings = (await session.execute(select(RepositoryFinding).where(RepositoryFinding.company_id == company.id).order_by(RepositoryFinding.observed_at.desc()))).scalars().all()
    secrets = (await session.execute(select(SecretIndicator).where(SecretIndicator.company_id == company.id).order_by(SecretIndicator.observed_at.desc()))).scalars().all()
    events = (await session.execute(select(CodeLeakEvent).where(CodeLeakEvent.company_id == company.id).order_by(CodeLeakEvent.occurred_at.desc()).limit(100))).scalars().all()
    return {
        "company": {"id": str(company.id), "name": company.name, "primary_domain": company.primary_domain},
        "available": bool(creds.get("token")),
        "reason": None if creds.get("token") else "A GitHub token is required for code search. Repository discovery still uses public endpoints.",
        "findings": rows(findings),
        "secret_indicators": rows(secrets),
        "events": rows(events),
        "note": "Secret values are masked and never stored. Findings are pattern-based candidates that need analyst validation.",
    }
