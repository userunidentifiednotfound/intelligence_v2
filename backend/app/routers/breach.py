from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ..deps import AuthContext, Db, CurrentAuth
from ..models import AuditLog, BreachAccessAudit, BreachIdentifier, BreachRecord, BreachSource, BreachSyncJob, Company
from ..services.breach import run_breach_sync
from ..services.ioc import IndicatorError, validate_indicator
from .serializers import row, rows

router = APIRouter(prefix="/api/companies/{company_id}/breach", tags=["breach"])
ALLOWED_PROVIDERS = {"haveibeenpwned", "dehashed", "darkweb_id"}


class SyncIn(BaseModel):
    providers: list[str] | None = None


class IdentifierIn(BaseModel):
    identifier: str = Field(min_length=3, max_length=320)
    identifier_type: str = "email"


async def _company(session, company_id: uuid.UUID) -> Company:
    company = await session.get(Company, company_id)
    if not company:
        raise HTTPException(status_code=404, detail="Company not found.")
    return company


async def _breach_payload(session, company: Company):
    sources = (await session.execute(select(BreachSource).order_by(BreachSource.provider))).scalars().all()
    identifiers = (await session.execute(select(BreachIdentifier).where(BreachIdentifier.company_id == company.id).order_by(BreachIdentifier.created_at.desc()))).scalars().all()
    records = (await session.execute(select(BreachRecord).where(BreachRecord.company_id == company.id).order_by(BreachRecord.password_exposed.desc(), BreachRecord.discovery_date.desc()).limit(1000))).scalars().all()
    jobs = (await session.execute(select(BreachSyncJob).where(BreachSyncJob.company_id == company.id).order_by(BreachSyncJob.created_at.desc()).limit(25))).scalars().all()
    return {"sources": rows(sources), "identifiers": rows(identifiers), "records": rows(records), "sync_jobs": rows(jobs)}


@router.get("")
async def get_breach(session: Db, auth: CurrentAuth, company_id: uuid.UUID):
    company = await _company(session, company_id)
    session.add(BreachAccessAudit(tenant_id=company.tenant_id, user_id=auth.id, action="view_company_breach_dashboard"))
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="breach.dashboard_viewed", resource_type="company", resource_id=str(company.id)))
    payload = await _breach_payload(session, company)
    await session.flush()
    payload["company"] = {"id": str(company.id), "name": company.name, "primary_domain": company.primary_domain}
    payload["notice"] = "Password material is never stored or displayed. A breach record is exposure, not evidence of active compromise. Do not use exposed credentials."
    return payload


@router.post("/identifiers", status_code=201)
async def add_identifier(body: IdentifierIn, session: Db, auth: CurrentAuth, company_id: uuid.UUID):
    if not auth.can("breach.sync"):
        raise HTTPException(status_code=403, detail="You do not have permission to manage breach identifiers.")
    company = await _company(session, company_id)
    itype = body.identifier_type.strip().lower()
    if itype not in ("email", "domain"):
        raise HTTPException(status_code=422, detail="Identifier type must be 'email' or 'domain'.")
    try:
        _, value = validate_indicator(itype, body.identifier)
    except IndicatorError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    stmt = pg_insert(BreachIdentifier).values(tenant_id=company.tenant_id, company_id=company.id, identifier=value[:320], identifier_type=itype, source="analyst_input").on_conflict_do_nothing(index_elements=["company_id", "identifier"])
    await session.execute(stmt)
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="breach.identifier_added", resource_type="company", resource_id=str(company.id), details={"identifier_type": itype}))
    await session.flush()
    return {"ok": True, "identifier": value, "identifier_type": itype}


@router.post("/sync")
async def sync_breach(body: SyncIn, session: Db, auth: CurrentAuth, company_id: uuid.UUID):
    if not auth.can("breach.sync"):
        raise HTTPException(status_code=403, detail="You do not have permission to run breach synchronization.")
    company = await _company(session, company_id)
    if body.providers:
        unknown = [p for p in body.providers if p not in ALLOWED_PROVIDERS]
        if unknown:
            raise HTTPException(status_code=422, detail="Unknown breach provider(s): " + ", ".join(unknown))
        providers = list(dict.fromkeys(body.providers))
    else:
        providers = ["haveibeenpwned", "dehashed", "darkweb_id"]
    jobs = []
    for p in providers:
        job = await run_breach_sync(session, company, p, auth.id)
        jobs.append(job)
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="breach.sync_run", resource_type="company", resource_id=str(company.id), details={"providers": providers, "jobs": [{"provider": j.provider, "status": j.status, "records": j.records_found} for j in jobs]}))
    await session.flush()
    payload = await _breach_payload(session, company)
    payload["company"] = {"id": str(company.id), "name": company.name, "primary_domain": company.primary_domain}
    payload["jobs_run"] = rows(jobs)
    payload["notice"] = "Password material is never stored or displayed. A breach record is exposure, not evidence of active compromise."
    return payload
