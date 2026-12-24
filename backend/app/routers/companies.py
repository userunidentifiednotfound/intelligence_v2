from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..deps import AuthContext, Db, client_ip, require_perm, CurrentAuth
from ..models import (
    AuditLog,
    BrandLogo,
    Company,
    CompanyDomain,
    CompanyProfile,
    Investigation,
    InvestigationFinding,
    InvestigationJob,
    InvestigationNote,
    InvestigationTimeline,
    Organization,
    RiskAssessment,
    User,
)
from ..services.collectors import COLLECTORS, COLLECTOR_MAP, COLLECTOR_NAMES
from ..services.domain import DomainValidationError, company_name_from_domain, normalize_domain
from ..services.risk import compute_company_counts
from ..services.reports import build_report
from ..services.docx_export import markdown_to_docx
from ..services.export_formats import markdown_to_html, markdown_to_pdf
from ..services.worker import worker
from .serializers import row, rows

router = APIRouter(prefix="/api", tags=["companies"])

CanCreate = Annotated[AuthContext, Depends(require_perm("investigation.create"))]
CanManage = Annotated[AuthContext, Depends(require_perm("investigation.manage"))]
CanEditCompany = Annotated[AuthContext, Depends(require_perm("company.edit"))]


class InvestigationCreate(BaseModel):
    domain: str = Field(min_length=1, max_length=2048)
    scope_mode: Literal["passive", "active"] = "passive"
    authorization_confirmed: bool = False
    authorization_statement: str | None = Field(default=None, max_length=1000)
    company_name: str | None = Field(default=None, max_length=220)
    organization_id: str | None = None


class CompanyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=220)
    industry: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=4000)
    website_url: str | None = Field(default=None, max_length=500)


class RetryIn(BaseModel):
    job_ids: list[str] | None = None
    scope_mode: Literal["passive", "active"] | None = None
    include_not_configured: bool = False
    authorization_confirmed: bool = False
    authorization_statement: str | None = Field(default=None, max_length=1000)


class NoteIn(BaseModel):
    note: str = Field(min_length=1, max_length=5000)


async def kick_worker() -> None:
    if worker._started:
        try:
            await worker.tick()
        except Exception:
            pass


async def _company_summary(session: AsyncSession, company: Company, include_tenant: bool = False) -> dict[str, Any]:
    latest = (
        await session.execute(select(Investigation).where(Investigation.company_id == company.id).order_by(Investigation.created_at.desc()).limit(1))
    ).scalar_one_or_none()
    profile = (await session.execute(select(CompanyProfile).where(CompanyProfile.company_id == company.id))).scalar_one_or_none()
    counts = (profile.data or {}).get("counts") if profile else None
    if not counts:
        counts = await compute_company_counts(session, company.id)
    risk = None
    if latest:
        risk = (
            await session.execute(select(RiskAssessment).where(RiskAssessment.investigation_id == latest.id).order_by(RiskAssessment.created_at.desc()).limit(1))
        ).scalar_one_or_none()
    crit_high = 0
    if latest:
        crit_high = int(
            (
                await session.execute(
                    select(func.count()).select_from(InvestigationFinding).where(
                        InvestigationFinding.investigation_id == latest.id,
                        InvestigationFinding.severity.in_(["critical", "high"]),
                        InvestigationFinding.verification_state != "Rejected",
                    )
                )
            ).scalar()
            or 0
        )
    total_findings = 0
    if latest:
        total_findings = int((await session.execute(select(func.count()).select_from(InvestigationFinding).where(InvestigationFinding.investigation_id == latest.id))).scalar() or 0)
    logo = (
        await session.execute(select(BrandLogo).where(BrandLogo.company_id == company.id).order_by(BrandLogo.created_at.desc()).limit(1))
    ).scalar_one_or_none()
    data = row(company)
    data.update({
        "logo": (
            {"id": str(logo.id), "filename": logo.filename, "content_type": logo.content_type, "width": logo.width, "height": logo.height, "image_url": f"/api/brand/logos/{logo.id}/image"}
            if logo is not None else None
        ),
        "counts": counts,
        "latest_investigation": {
            "id": str(latest.id), "status": latest.status, "scope_mode": latest.scope_mode,
            "created_at": latest.created_at.isoformat() if latest.created_at else None,
            "completed_at": latest.completed_at.isoformat() if latest.completed_at else None,
            "risk_score": risk.score if risk else (profile.data or {}).get("risk_score") if profile else None,
            "risk_grade": risk.grade if risk else (profile.data or {}).get("risk_grade") if profile else None,
            "findings_count": total_findings,
            "critical_high_findings": crit_high,
        } if latest else None,
        "profile": (profile.data or {}) if profile else {},
    })
    if include_tenant:
        org = await session.get(Organization, company.tenant_id)
        data["tenant_name"] = org.name if org else None
    return data


@router.post("/investigations", status_code=201)
async def create_investigation(
    body: InvestigationCreate,
    background: BackgroundTasks,
    session: Db,
    auth: CanCreate,
):
    if not body.authorization_confirmed:
        raise HTTPException(
            status_code=422,
            detail="You must confirm that you are authorized to investigate this domain before starting.",
        )
    if body.scope_mode == "active" and not get_settings().active_scan_enabled:
        raise HTTPException(status_code=422, detail="Active probing is disabled by platform policy. Use passive scope.")
    try:
        domain = normalize_domain(body.domain)
    except DomainValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    settings = get_settings()
    effective_tenant = auth.tenant_id
    if auth.cross_tenant and body.organization_id:
        try:
            org_id = uuid.UUID(body.organization_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid organization id.")
        org = await session.get(Organization, org_id)
        if not org:
            raise HTTPException(status_code=404, detail="Organization not found.")
        effective_tenant = org.id

    # Domain normalization may collapse "www." and URLs to a registrable host.
    candidates = (await session.execute(select(Company).where(Company.primary_domain == domain))).scalars().all()
    company = next((c for c in candidates if c.tenant_id == effective_tenant), None) or (candidates[0] if candidates else None)
    previous_investigation = None
    if company is not None:
        invs = (
            await session.execute(select(Investigation).where(Investigation.company_id == company.id).order_by(Investigation.created_at.desc()).limit(5))
        ).scalars().all()
        active = next((i for i in invs if i.status in ("new", "running")), None)
        if active:
            return {
                "company_id": str(company.id), "investigation_id": str(active.id), "status": active.status,
                "reused": True, "company_existed": True, "company_name": company.name, "primary_domain": company.primary_domain,
                "message": "An investigation for this company is already running. Showing the existing investigation.",
            }
        previous_investigation = str(invs[0].id) if invs else None
    else:
        company = Company(
            tenant_id=effective_tenant,
            name=(body.company_name or company_name_from_domain(domain)).strip()[:220],
            primary_domain=domain,
            created_by=auth.id,
        )
        session.add(company)
        await session.flush()

    domain_rows = (await session.execute(select(CompanyDomain).where(CompanyDomain.company_id == company.id))).scalars().all()
    if not any(d.domain == domain for d in domain_rows):
        session.add(CompanyDomain(tenant_id=company.tenant_id, company_id=company.id, domain=domain, is_primary=not any(d.is_primary for d in domain_rows), source="user_input", first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc)))

    now = datetime.now(timezone.utc)
    statement = (body.authorization_statement or "").strip() or f"User {auth.username} confirmed authorization to investigate {domain} ({body.scope_mode} scope)."
    inv = Investigation(
        tenant_id=company.tenant_id,
        company_id=company.id,
        primary_domain=domain,
        status="new",
        scope_mode=body.scope_mode,
        authorized_by=auth.id,
        authorization_statement=statement[:1000],
        authorized_at=now,
        started_by=auth.id,
        summary={"previous_investigation_id": previous_investigation} if previous_investigation else {},
    )
    session.add(inv)
    await session.flush()
    session.add(InvestigationTimeline(tenant_id=company.tenant_id, investigation_id=inv.id, event_type="investigation_created", message=f"Investigation created for {domain} with {body.scope_mode} scope.", meta={"scope_mode": body.scope_mode, "created_by": auth.username, "authorization_statement": statement[:500]}))
    for c in COLLECTORS:
        session.add(InvestigationJob(tenant_id=company.tenant_id, investigation_id=inv.id, collector=c.name, status="pending", attempt=0, max_attempts=max(1, settings.job_max_attempts), timeout_seconds=max(30, c.timeout_seconds)))
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="investigation.created", resource_type="investigation", resource_id=str(inv.id), details={"domain": domain, "scope_mode": body.scope_mode, "company_id": str(company.id)}, ip_address=None))
    await session.flush()
    await session.commit()
    background.add_task(kick_worker)
    return {
        "company_id": str(company.id), "investigation_id": str(inv.id), "status": inv.status, "reused": False,
        "company_existed": previous_investigation is not None, "company_name": company.name, "primary_domain": domain,
        "previous_investigation_id": previous_investigation, "scope_mode": inv.scope_mode,
    }


@router.get("/companies")
async def list_companies(session: Db, auth: CurrentAuth, q: str | None = Query(default=None, max_length=200)):
    stmt = select(Company).order_by(Company.updated_at.desc())
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(Company.name.ilike(like), Company.primary_domain.ilike(like)))
    if not auth.cross_tenant:
        stmt = stmt.where(Company.tenant_id == auth.tenant_id)
    comps = (await session.execute(stmt.limit(200))).scalars().all()
    return {"companies": [await _company_summary(session, c, include_tenant=auth.cross_tenant) for c in comps]}


@router.get("/companies/{company_id}")
async def get_company(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    company = await session.get(Company, company_id)
    if not company:
        raise HTTPException(status_code=404, detail="Company not found.")
    data = await _company_summary(session, company, include_tenant=auth.cross_tenant)
    domains = (await session.execute(select(CompanyDomain).where(CompanyDomain.company_id == company.id))).scalars().all()
    data["domains"] = rows(domains)
    invs = (await session.execute(select(Investigation).where(Investigation.company_id == company.id).order_by(Investigation.created_at.desc()).limit(20))).scalars().all()
    data["investigations"] = rows(invs, exclude=("summary", "authorization_statement"))
    return data


@router.patch("/companies/{company_id}")
async def update_company(company_id: uuid.UUID, body: CompanyUpdate, session: Db, auth: CanEditCompany):
    company = await session.get(Company, company_id)
    if not company:
        raise HTTPException(status_code=404, detail="Company not found.")
    changes = {}
    if body.name is not None:
        company.name = body.name.strip()
        changes["name"] = company.name
    if body.industry is not None:
        company.industry = body.industry.strip() or None
        changes["industry"] = company.industry
    if body.description is not None:
        company.description = body.description.strip() or None
        changes["description"] = company.description
    if body.website_url is not None:
        u = body.website_url.strip()
        if u and not u.startswith(("http://", "https://")):
            u = "https://" + u
        company.website_url = u or None
        changes["website_url"] = company.website_url
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="company.updated", resource_type="company", resource_id=str(company.id), details=changes))
    await session.flush()
    return await _company_summary(session, company, include_tenant=auth.cross_tenant)


@router.get("/companies/{company_id}/export")
async def export_company_report(company_id: uuid.UUID, session: Db, auth: CurrentAuth, format: str = "pdf"):
    """Download a company report built from stored records only, in PDF, HTML or DOCX."""
    if not auth.can("report.view"):
        raise HTTPException(status_code=403, detail="You do not have permission to download reports.")
    company = await session.get(Company, company_id)
    if not company:
        raise HTTPException(status_code=404, detail="Company not found.")
    fmt = (format or "pdf").lower()
    if fmt not in ("pdf", "html", "docx"):
        raise HTTPException(status_code=422, detail="format must be 'pdf', 'html' or 'docx'.")
    report = await build_report(session, company, None, "executive")
    title = report["title"]
    safe_title = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in title)[:80].strip("-") or "dwi-report"
    session.add(AuditLog(tenant_id=company.tenant_id, user_id=auth.id, action="company.exported", resource_type="company", resource_id=str(company.id), details={"format": fmt, "kind": "company_report"}))
    await session.flush()
    if fmt == "html":
        content = markdown_to_html(title, report["content_markdown"]).encode("utf-8")
        return Response(content=content, media_type="text/html; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{safe_title}.html"', "Content-Length": str(len(content))})
    if fmt == "docx":
        content = markdown_to_docx(title, report["content_markdown"])
        return Response(content=content, media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document", headers={"Content-Disposition": f'attachment; filename="{safe_title}.docx"', "Content-Length": str(len(content))})
    content = markdown_to_pdf(title, report["content_markdown"])
    return Response(content=content, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{safe_title}.pdf"', "Content-Length": str(len(content))})


@router.get("/companies/{company_id}/investigations")
async def company_investigations(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    company = await session.get(Company, company_id)
    if not company:
        raise HTTPException(status_code=404, detail="Company not found.")
    invs = (await session.execute(select(Investigation).where(Investigation.company_id == company_id).order_by(Investigation.created_at.desc()).limit(100))).scalars().all()
    out = []
    for inv in invs:
        jobs = (await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv.id))).scalars().all()
        out.append({**row(inv), "jobs_summary": _jobs_summary(jobs)})
    return {"investigations": out}


def _jobs_summary(jobs: list[InvestigationJob]) -> dict[str, Any]:
    statuses = [j.status for j in jobs]
    return {
        "total": len(jobs), "completed": statuses.count("completed"), "partial": statuses.count("partial"),
        "failed": statuses.count("failed"), "not_configured": statuses.count("not_configured"), "cancelled": statuses.count("cancelled"),
        "pending": statuses.count("pending"), "running": statuses.count("running"),
    }


@router.get("/investigations/{investigation_id}")
async def get_investigation(investigation_id: uuid.UUID, session: Db, auth: CurrentAuth):
    inv = await session.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    company = await session.get(Company, inv.company_id)
    jobs = (await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv.id))).scalars().all()
    jobs_sorted = sorted(jobs, key=lambda j: COLLECTOR_NAMES.index(j.collector) if j.collector in COLLECTOR_NAMES else 999)
    job_out = []
    for j in jobs_sorted:
        defn = COLLECTOR_MAP.get(j.collector)
        job_out.append({**row(j), "label": defn.label if defn else j.collector, "description": defn.description if defn else "", "active_probe": defn.active_probe if defn else False})
    risk = (await session.execute(select(RiskAssessment).where(RiskAssessment.investigation_id == inv.id).order_by(RiskAssessment.created_at.desc()).limit(1))).scalar_one_or_none()
    notes = (await session.execute(select(InvestigationNote).where(InvestigationNote.investigation_id == inv.id).order_by(InvestigationNote.created_at.desc()).limit(100))).scalars().all()
    author_names = {}
    if notes:
        author_ids = {n.author_id for n in notes if n.author_id}
        if author_ids:
            author_names = {u.id: u.display_name for u in (await session.execute(select(User).where(User.id.in_(author_ids)))).scalars().all()}
    timeline = (await session.execute(select(InvestigationTimeline).where(InvestigationTimeline.investigation_id == inv.id).order_by(InvestigationTimeline.created_at.desc()).limit(200))).scalars().all()
    findings = (await session.execute(select(InvestigationFinding).where(InvestigationFinding.investigation_id == inv.id))).scalars().all()
    sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.severity in sev:
            sev[f.severity] += 1
    author = await session.get(User, inv.started_by) if inv.started_by else None
    return {
        "investigation": row(inv),
        "company": await _company_summary(session, company, include_tenant=auth.cross_tenant) if company else None,
        "jobs": job_out,
        "jobs_summary": _jobs_summary(jobs),
        "severity_counts": sev,
        "findings_count": len(findings),
        "risk": row(risk) if risk else None,
        "notes": [{**row(n), "author_name": author_names.get(n.author_id, "Unknown")} for n in notes],
        "timeline": rows(timeline),
        "analyst": {"id": str(author.id), "username": author.username, "display_name": author.display_name} if author else None,
        "can_manage": auth.can("investigation.manage"),
    }


@router.post("/investigations/{investigation_id}/retry")
async def retry_investigation(investigation_id: uuid.UUID, body: RetryIn, background: BackgroundTasks, session: Db, auth: CanManage):
    inv = await session.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    jobs = (await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv.id))).scalars().all()
    by_id = {str(j.id): j for j in jobs}
    by_name = {j.collector: j for j in jobs}
    selected: list[InvestigationJob] = []
    scope_changed = False
    if body.scope_mode == "active" and inv.scope_mode != "active":
        if not body.authorization_confirmed:
            raise HTTPException(status_code=422, detail="Active scope requires confirmation that you are authorized to probe this domain.")
        if not get_settings().active_scan_enabled:
            raise HTTPException(status_code=422, detail="Active probing is disabled by platform policy.")
        inv.scope_mode = "active"
        inv.authorized_by = auth.id
        inv.authorized_at = datetime.now(timezone.utc)
        inv.authorization_statement = ((body.authorization_statement or "").strip() or f"User {auth.username} confirmed authorization for active probing of {inv.primary_domain}.")[:1000]
        scope_changed = True
    if body.job_ids:
        for jid in body.job_ids:
            if jid not in by_id:
                raise HTTPException(status_code=400, detail=f"Job {jid} does not belong to this investigation.")
            selected.append(by_id[jid])
    else:
        selected.extend(j for j in jobs if j.status == "failed")
        if body.include_not_configured or scope_changed:
            for j in jobs:
                defn = COLLECTOR_MAP.get(j.collector)
                if j.status == "not_configured" and defn and defn.active_probe:
                    selected.append(j)
            if scope_changed and by_name.get("correlation"):
                selected.append(by_name["correlation"])
    # dedupe
    uniq = {j.id: j for j in selected}
    active_eligible = [j for j in uniq.values() if j.status not in ("pending", "running")]
    if not active_eligible:
        raise HTTPException(status_code=400, detail="No failed or eligible collectors to retry.")
    now = datetime.now(timezone.utc)
    for j in active_eligible:
        j.status = "pending"
        j.attempt = 0
        j.error = None
        j.started_at = None
        j.completed_at = None
        j.records_processed = 0
        j.updated_at = now
        defn = COLLECTOR_MAP.get(j.collector)
        if defn is not None:
            j.timeout_seconds = max(30, defn.timeout_seconds)
    inv.status = "running"
    inv.completed_at = None
    inv.cancel_requested = False
    session.add(InvestigationTimeline(tenant_id=inv.tenant_id, investigation_id=inv.id, event_type="investigation_reopened", message=f"{len(active_eligible)} collector(s) queued for retry by {auth.username}." + (" Active scope was authorized for this retry." if scope_changed else ""), meta={"collectors": sorted({j.collector for j in active_eligible}), "scope_mode": inv.scope_mode}))
    session.add(AuditLog(tenant_id=inv.tenant_id, user_id=auth.id, action="investigation.retry", resource_type="investigation", resource_id=str(inv.id), details={"collectors": sorted({j.collector for j in active_eligible}), "scope_changed": scope_changed}))
    await session.flush()
    background.add_task(kick_worker)
    return {"ok": True, "queued": sorted({j.collector for j in active_eligible}), "scope_mode": inv.scope_mode, "status": inv.status}


@router.post("/investigations/{investigation_id}/cancel")
async def cancel_investigation(investigation_id: uuid.UUID, background: BackgroundTasks, session: Db, auth: CanManage):
    inv = await session.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    if inv.status in ("completed", "failed", "partial", "cancelled"):
        # Allow cancelling only active work.
        running_or_pending = (await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv.id, InvestigationJob.status.in_(["pending", "running"])))).scalars().all()
        if not running_or_pending:
            raise HTTPException(status_code=409, detail="This investigation has already finished.")
    now = datetime.now(timezone.utc)
    inv.cancel_requested = True
    jobs = (await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv.id))).scalars().all()
    for j in jobs:
        if j.status == "pending":
            j.status = "cancelled"
            j.completed_at = now
            j.error = "Cancelled by user."
    session.add(InvestigationTimeline(tenant_id=inv.tenant_id, investigation_id=inv.id, event_type="investigation_cancel_requested", message=f"Cancellation requested by {auth.username}.", meta={"user": auth.username}))
    session.add(AuditLog(tenant_id=inv.tenant_id, user_id=auth.id, action="investigation.cancel", resource_type="investigation", resource_id=str(inv.id)))
    await session.flush()
    background.add_task(kick_worker)
    background.add_task(worker.request_cancel, inv.id)
    return {"ok": True, "status": "cancelling"}


@router.get("/investigations/{investigation_id}/compare/{other_id}")
async def compare_investigations(investigation_id: uuid.UUID, other_id: uuid.UUID, session: Db, auth: CurrentAuth):
    a = await session.get(Investigation, investigation_id)
    b = await session.get(Investigation, other_id)
    if not a or not b:
        raise HTTPException(status_code=404, detail="Investigation not found.")

    async def snapshot(inv: Investigation):
        risk = (await session.execute(select(RiskAssessment).where(RiskAssessment.investigation_id == inv.id).order_by(RiskAssessment.created_at.desc()).limit(1))).scalar_one_or_none()
        jobs = (await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv.id))).scalars().all()
        findings = int((await session.execute(select(func.count()).select_from(InvestigationFinding).where(InvestigationFinding.investigation_id == inv.id))).scalar() or 0)
        sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in (await session.execute(select(InvestigationFinding.severity).where(InvestigationFinding.investigation_id == inv.id))).scalars().all():
            if f in sev:
                sev[f] += 1
        return {
            "id": str(inv.id), "status": inv.status, "scope_mode": inv.scope_mode,
            "created_at": inv.created_at.isoformat() if inv.created_at else None,
            "completed_at": inv.completed_at.isoformat() if inv.completed_at else None,
            "risk_score": risk.score if risk else None, "risk_grade": risk.grade if risk else None,
            "severity_counts": sev, "findings_count": findings, "jobs_summary": _jobs_summary(jobs),
            "collectors": {j.collector: {"status": j.status, "records": j.records_processed} for j in jobs},
            "counts": (inv.summary or {}).get("counts", {}),
        }

    sa, sb = await snapshot(a), await snapshot(b)
    deltas: dict[str, Any] = {}
    if sa["risk_score"] is not None and sb["risk_score"] is not None:
        deltas["risk_score"] = round(sb["risk_score"] - sa["risk_score"], 1)
    for key in ("findings_count",):
        deltas[key] = sb[key] - sa[key]
    for sev_key in ("critical", "high", "medium", "low"):
        deltas[f"{sev_key}_findings"] = sb["severity_counts"].get(sev_key, 0) - sa["severity_counts"].get(sev_key, 0)
    count_keys = set(sa["counts"]) | set(sb["counts"])
    deltas["counts"] = {k: (sb["counts"].get(k, 0) - sa["counts"].get(k, 0)) for k in sorted(count_keys)}
    changed_collectors = []
    for name in sorted(set(sa["collectors"]) | set(sb["collectors"])):
        ca, cb = sa["collectors"].get(name), sb["collectors"].get(name)
        if ca != cb:
            changed_collectors.append({"collector": name, "older": ca, "newer": cb})
    return {"base": sa, "compare": sb, "deltas": deltas, "changed_collectors": changed_collectors}


@router.get("/investigations/{investigation_id}/export")
async def export_investigation(investigation_id: uuid.UUID, session: Db, auth: CurrentAuth):
    from ..models import Evidence

    inv = await session.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    jobs = (await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv.id))).scalars().all()
    findings = (await session.execute(select(InvestigationFinding).where(InvestigationFinding.investigation_id == inv.id).order_by(InvestigationFinding.created_at.asc()))).scalars().all()
    risk = (await session.execute(select(RiskAssessment).where(RiskAssessment.investigation_id == inv.id).order_by(RiskAssessment.created_at.desc()).limit(1))).scalar_one_or_none()
    evidence = (await session.execute(select(Evidence.id, Evidence.kind, Evidence.sha256, Evidence.created_at, Evidence.source).where(Evidence.investigation_id == inv.id))).all()
    notes = (await session.execute(select(InvestigationNote).where(InvestigationNote.investigation_id == inv.id))).scalars().all()
    payload = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "exported_by": auth.username,
        "investigation": row(inv),
        "jobs": rows(jobs),
        "risk_assessment": row(risk) if risk else None,
        "findings": rows(findings),
        "evidence_references": [{"id": str(e.id), "kind": e.kind, "sha256": e.sha256, "created_at": e.created_at.isoformat(), "source": e.source} for e in evidence],
        "notes": rows(notes),
    }
    session.add(AuditLog(tenant_id=inv.tenant_id, user_id=auth.id, action="investigation.exported", resource_type="investigation", resource_id=str(inv.id), details={"findings": len(findings)}))
    await session.flush()
    content = json.dumps(payload, indent=2, default=str)
    return Response(content=content, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="dwi-investigation-{inv.id}.json"'})


@router.post("/investigations/{investigation_id}/notes", status_code=201)
async def add_note(investigation_id: uuid.UUID, body: NoteIn, session: Db, auth: CurrentAuth):
    if not auth.can("notes.manage"):
        raise HTTPException(status_code=403, detail="You do not have permission to add notes.")
    inv = await session.get(Investigation, investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    note = InvestigationNote(tenant_id=inv.tenant_id, investigation_id=inv.id, author_id=auth.id, note=body.note.strip())
    session.add(note)
    session.add(InvestigationTimeline(tenant_id=inv.tenant_id, investigation_id=inv.id, event_type="note_added", message=f"Analyst note added by {auth.display_name}."))
    session.add(AuditLog(tenant_id=inv.tenant_id, user_id=auth.id, action="investigation.note_added", resource_type="investigation", resource_id=str(inv.id)))
    await session.flush()
    return {**row(note), "author_name": auth.display_name}
