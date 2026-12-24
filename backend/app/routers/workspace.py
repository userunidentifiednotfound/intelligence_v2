from __future__ import annotations

import json
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel
from sqlalchemy import func, select

from ..deps import AuthContext, Db, CurrentAuth
from ..models import (
    ApiIntegration,
    AssetRelationship,
    AuditLog,
    BrandAlias,
    BrandLogo,
    BrandProfile,
    Certificate,
    Company,
    CompanyDomain,
    DnsRecord,
    DomainAsset,
    Evidence,
    EvidenceAccessLog,
    ImpersonationCandidate,
    Investigation,
    InvestigationFinding,
    InvestigationJob,
    InvestigationTimeline,
    IpAddress,
    LogoMatch,
    OpenPort,
    Repository,
    RepositoryFinding,
    RiskAssessment,
    SecretIndicator,
    Stakeholder,
    Subdomain,
    Technology,
    TechnologyCveMatch,
    ThreatEvent,
    UrlAsset,
    User,
    WebService,
)
from ..services.evidence import read_artifact
from ..services.providers import effective_credentials
from ..services.searxng import get_config
from .companies import _company_summary
from .serializers import row, rows

router = APIRouter(prefix="/api", tags=["workspace"])


async def _company(session, company_id: uuid.UUID) -> Company:
    company = await session.get(Company, company_id)
    if not company:
        raise HTTPException(status_code=404, detail="Company not found.")
    return company


async def _latest_investigation(session, company_id: uuid.UUID) -> Investigation | None:
    return (await session.execute(select(Investigation).where(Investigation.company_id == company_id).order_by(Investigation.created_at.desc()).limit(1))).scalar_one_or_none()


async def _latest_risk(session, company_id: uuid.UUID, investigation_id: uuid.UUID | None = None) -> RiskAssessment | None:
    stmt = select(RiskAssessment).where(RiskAssessment.company_id == company_id)
    if investigation_id:
        stmt = stmt.where(RiskAssessment.investigation_id == investigation_id)
    return (await session.execute(stmt.order_by(RiskAssessment.created_at.desc()).limit(1))).scalar_one_or_none()


async def _company_rows(session, model, company_id: uuid.UUID, order_by=None, limit: int | None = None):
    stmt = select(model).where(model.company_id == company_id)
    if order_by is not None:
        stmt = stmt.order_by(order_by)
    if limit:
        stmt = stmt.limit(limit)
    return (await session.execute(stmt)).scalars().all()


@router.get("/companies/{company_id}/overview")
async def overview(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    company = await _company(session, company_id)
    summary = await _company_summary(session, company, include_tenant=auth.cross_tenant)
    inv = await _latest_investigation(session, company_id)
    risk = await _latest_risk(session, company_id, inv.id if inv else None) or await _latest_risk(session, company_id)
    findings = []
    timeline = []
    jobs_summary: dict[str, int] = {}
    if inv:
        findings = (
            await session.execute(
                select(InvestigationFinding)
                .where(InvestigationFinding.investigation_id == inv.id, InvestigationFinding.severity.in_(["critical", "high", "medium"]))
                .order_by(InvestigationFinding.risk_score.desc(), InvestigationFinding.created_at.desc())
                .limit(12)
            )
        ).scalars().all()
        timeline = (
            await session.execute(select(InvestigationTimeline).where(InvestigationTimeline.investigation_id == inv.id).order_by(InvestigationTimeline.created_at.desc()).limit(10))
        ).scalars().all()
        jobs = (await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv.id))).scalars().all()
        st = [j.status for j in jobs]
        jobs_summary = {k: st.count(k) for k in ("completed", "partial", "failed", "not_configured", "running", "pending", "cancelled")}
    evidence_count = int((await session.execute(select(func.count()).select_from(Evidence).where(Evidence.company_id == company_id))).scalar() or 0)
    return {
        "company": summary,
        "latest_investigation": {**row(inv), "jobs_summary": jobs_summary} if inv else None,
        "risk": row(risk) if risk else None,
        "top_findings": rows(findings),
        "timeline": rows(timeline),
        "evidence_count": evidence_count,
        "counts": summary["counts"],
    }


@router.get("/companies/{company_id}/domains")
async def domains_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    cds = await _company_rows(session, CompanyDomain, company_id)
    doms = await _company_rows(session, DomainAsset, company_id, order_by=DomainAsset.domain)
    subs = await _company_rows(session, Subdomain, company_id, order_by=Subdomain.subdomain)
    return {
        "company_domains": rows(cds),
        "domains": rows(doms),
        "subdomains": rows(subs),
        "counts": {"domains": len(doms), "subdomains": len(subs), "resolved_subdomains": sum(1 for s in subs if s.resolution_status == "resolved")},
    }


@router.get("/companies/{company_id}/infrastructure")
async def infrastructure_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    ips = await _company_rows(session, IpAddress, company_id, order_by=IpAddress.ip)
    ports = await _company_rows(session, OpenPort, company_id, order_by=OpenPort.port)
    services = await _company_rows(session, WebService, company_id, order_by=WebService.hostname)
    return {"ip_addresses": rows(ips), "open_ports": rows(ports), "web_services": rows(services), "counts": {"ips": len(ips), "open_ports": len(ports), "web_services": len(services)}}


@router.get("/companies/{company_id}/dns")
async def dns_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    recs = await _company_rows(session, DnsRecord, company_id, order_by=DnsRecord.record_type)
    counts: dict[str, int] = defaultdict(int)
    for r in recs:
        counts[r.record_type] += 1
    return {"records": rows(recs), "counts": dict(counts)}


@router.get("/companies/{company_id}/certificates")
async def certificates_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    certs = await _company_rows(session, Certificate, company_id, order_by=Certificate.not_after)
    return {"certificates": rows(certs)}


@router.get("/companies/{company_id}/technology")
async def technology_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    techs = await _company_rows(session, Technology, company_id, order_by=Technology.hostname)
    return {"technologies": rows(techs), "counts": {"total": len(techs), "versioned": sum(1 for t in techs if t.version), "with_cpe": sum(1 for t in techs if t.cpe)}}


@router.get("/companies/{company_id}/tech-intel")
async def tech_intel_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    techs = await _company_rows(session, Technology, company_id, order_by=Technology.hostname)
    matches = await _company_rows(session, TechnologyCveMatch, company_id, order_by=TechnologyCveMatch.risk_score.desc())
    by_tech: dict[tuple[str, str, str], list[TechnologyCveMatch]] = defaultdict(list)
    for m in matches:
        by_tech[(m.hostname, m.product, m.version)].append(m)
    out = []
    for t in techs:
        cves = by_tech.get((t.hostname, t.name, t.version or ""), [])
        out.append({**row(t), "cves": rows(cves), "cve_count": len(cves), "kev_count": sum(1 for c in cves if c.kev), "max_cvss": max([c.cvss_score or 0 for c in cves], default=0)})
    return {
        "technologies": out,
        "summary": {
            "technologies": len(techs), "versioned": sum(1 for t in techs if t.version), "with_cpe": sum(1 for t in techs if t.cpe),
            "without_version": sum(1 for t in techs if not t.version), "without_cpe": sum(1 for t in techs if not t.cpe),
            "cve_matches": len(matches), "unique_cves": len({m.cve_id for m in matches}), "kev": sum(1 for m in matches if m.kev),
        },
        "note": "CVE correlation requires both an observed version and a verified CPE mapping. Product detection alone does not imply a vulnerability.",
    }


@router.get("/companies/{company_id}/repositories")
async def repositories_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    repos = await _company_rows(session, Repository, company_id, order_by=Repository.observed_at.desc())
    findings = await _company_rows(session, RepositoryFinding, company_id, order_by=RepositoryFinding.observed_at.desc())
    secrets = await _company_rows(session, SecretIndicator, company_id, order_by=SecretIndicator.observed_at.desc())
    gh = await session.get(ApiIntegration, "github")
    gh_creds = effective_credentials("github", gh)
    return {
        "repositories": rows(repos),
        "code_findings": rows(findings),
        "secret_indicators": rows(secrets),
        "code_search": {"available": bool(gh_creds.get("token")), "reason": None if gh_creds.get("token") else "A GitHub token is required for code search. Repository discovery still uses public endpoints."},
        "counts": {"repositories": len(repos), "official_candidates": sum(1 for r in repos if (r.meta or {}).get("official_identity_candidate")), "code_findings": len(findings), "secret_indicators": len(secrets)},
    }


@router.get("/companies/{company_id}/vulnerabilities")
async def vulnerabilities_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    matches = await _company_rows(session, TechnologyCveMatch, company_id, order_by=TechnologyCveMatch.risk_score.desc())
    sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    for m in matches:
        sev[m.severity] = sev.get(m.severity, 0) + 1
    return {
        "vulnerabilities": rows(matches),
        "summary": {"total": len(matches), "unique_cves": len({m.cve_id for m in matches}), "kev": sum(1 for m in matches if m.kev), "severity": sev, "max_cvss": max([m.cvss_score or 0 for m in matches], default=0)},
        "note": "Matches come from version-aware NVD CPE queries joined with CISA KEV. They are corroborated product/version matches, not exploit tests. Confirm backported fixes with the asset owner.",
    }


@router.get("/companies/{company_id}/cve-tree")
async def cve_tree_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    company = await _company(session, company_id)
    techs = await _company_rows(session, Technology, company_id, order_by=Technology.hostname)
    matches = await _company_rows(session, TechnologyCveMatch, company_id, order_by=TechnologyCveMatch.risk_score.desc())
    by_key: dict[tuple[str, str, str], list[TechnologyCveMatch]] = defaultdict(list)
    for m in matches:
        by_key[(m.hostname, m.product, m.version)].append(m)
    hosts_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for t in techs:
        cves = by_key.get((t.hostname, t.name, t.version or ""), [])
        hosts_map[t.hostname].append({
            "id": str(t.id), "name": t.name, "vendor": t.vendor, "version": t.version, "category": t.category, "cpe": t.cpe,
            "confidence": t.confidence, "evidence": t.evidence,
            "cves": [
                {
                    "id": str(c.id), "cve_id": c.cve_id, "title": c.title, "cvss_score": c.cvss_score, "cvss_vector": c.cvss_vector,
                    "severity": c.severity, "kev": c.kev, "kev_due_date": c.kev_due_date, "kev_ransomware": c.kev_ransomware,
                    "exploit_available": c.exploit_available, "cwe": c.cwe, "risk_score": c.risk_score, "confidence": c.confidence,
                    "validation_state": c.validation_state, "source": c.source, "evidence": c.evidence,
                }
                for c in cves
            ],
            "cve_count": len(cves), "max_risk": max([c.risk_score or 0 for c in cves], default=0),
        })
    hosts = [
        {
            "hostname": h, "technologies": sorted(tech_list, key=lambda x: (-x["max_risk"], x["name"])),
            "cve_count": sum(t["cve_count"] for t in tech_list),
            "max_risk": max([t["max_risk"] for t in tech_list], default=0),
        }
        for h, tech_list in sorted(hosts_map.items())
    ]
    return {
        "root": {"label": company.primary_domain, "company": company.name, "risk": (await _latest_risk(session, company_id)).score if await _latest_risk(session, company_id) else None},
        "hosts": hosts,
        "note": "Tree path: Asset → Detected technology → Product/version → CPE match → CVE → CVSS/KEV → Evidence → Risk. Empty CVE lists mean no version-aware match was found, not that the asset is safe.",
    }


@router.get("/companies/{company_id}/urls")
async def urls_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    urls = await _company_rows(session, UrlAsset, company_id, order_by=UrlAsset.kind)
    counts: dict[str, int] = defaultdict(int)
    for u in urls:
        counts[u.kind] += 1
    return {"urls": rows(urls), "counts": dict(counts)}


@router.get("/companies/{company_id}/exposure")
async def exposure_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    inv = await _latest_investigation(session, company_id)
    documents: list[dict[str, Any]] = []
    images: list[dict[str, Any]] = []
    summary: dict[str, Any] | None = None
    job_info: dict[str, Any] | None = None
    if inv:
        findings = (
            await session.execute(
                select(InvestigationFinding)
                .where(
                    InvestigationFinding.company_id == company_id,
                    InvestigationFinding.investigation_id == inv.id,
                    InvestigationFinding.collector == "public_exposure",
                )
                .order_by(InvestigationFinding.created_at.asc())
            )
        ).scalars().all()
        for f in findings:
            details = dict(f.details or {})
            kind = details.get("kind")
            item = {
                **details,
                "id": str(f.id),
                "finding_title": f.title,
                "finding_description": f.description,
                "severity": f.severity,
                "verification_state": f.verification_state,
                "confidence": f.confidence,
                "risk_score": f.risk_score,
                "source": f.source,
                "created_at": f.created_at.isoformat() if f.created_at else None,
            }
            if kind == "document":
                documents.append(item)
            elif kind == "image":
                images.append(item)
            elif kind == "summary":
                summary = item
        job = (
            await session.execute(
                select(InvestigationJob).where(
                    InvestigationJob.investigation_id == inv.id,
                    InvestigationJob.collector == "public_exposure",
                )
            )
        ).scalar_one_or_none()
        if job is not None:
            job_info = {
                "id": str(job.id),
                "status": job.status,
                "records_processed": job.records_processed,
                "error": job.error,
                "source_meta": job.source_meta or {},
                "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            }
    base, enabled = await get_config(session)
    return {
        "documents": documents,
        "images": images,
        "summary": summary,
        "job": job_info,
        "counts": {
            "documents": len(documents),
            "images": len(images),
            "sensitive_documents": sum(1 for d in documents if d.get("sensitivity_flags")),
            "lookalike_images": sum(1 for i in images if i.get("reference_type") == "lookalike_domain"),
            "logo_matches": sum(len(i.get("logo_matches") or []) for i in images),
        },
        "searxng": {"configured": bool(base), "enabled": enabled},
        "note": "Passive public search through SearXNG. Documents are stored as metadata only and are not downloaded or opened. Search results can be stale and are not exhaustive. Image similarity is not proof of counterfeiting.",
    }


@router.get("/companies/{company_id}/logo-protection")
async def logo_protection_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    inv = await _latest_investigation(session, company_id)
    logos = await _company_rows(session, BrandLogo, company_id, order_by=BrandLogo.created_at.desc())
    matches = await _company_rows(session, LogoMatch, company_id, order_by=LogoMatch.detected_at.desc())
    candidates = await _company_rows(session, ImpersonationCandidate, company_id)
    candidate_map = {str(c.id): c for c in candidates}
    candidate_domain_map = {c.candidate_domain.lower(): c for c in candidates}

    ref_rank = {"lookalike_domain": 0, "third_party_brand_reference": 1, "official_domain": 2}
    state_rank = {"Corroborated": 0, "Verified": 1, "Observed": 2, "Candidate": 3, "Rejected": 4}
    match_items: list[dict[str, Any]] = []
    for m in matches:
        ev = dict(m.evidence or {})
        cand = candidate_map.get(str(m.candidate_id)) if m.candidate_id else None
        if cand is None and ev.get("candidate_domain"):
            cand = candidate_domain_map.get(str(ev.get("candidate_domain")).lower())
        ref = ev.get("reference_type")
        if not ref:
            if cand is not None or m.candidate_id:
                ref = "lookalike_domain"
            elif ev.get("official_host"):
                ref = "official_domain"
            else:
                ref = "third_party_brand_reference"
        match_items.append({
            **{k: v for k, v in row(m).items() if k not in ("evidence", "phash")},
            "image_url": f"/api/logo-matches/{m.id}/image",
            "original_image_url": m.image_url,
            "page_host": ev.get("page_host"),
            "reference_type": ref,
            "official_host": bool(ev.get("official_host")) or ref == "official_domain",
            "candidate_domain": cand.candidate_domain if cand is not None else ev.get("candidate_domain"),
            "candidate_state": cand.state if cand is not None else None,
            "page_title": ev.get("page_title"),
            "search_source": ev.get("search_source") or m.detection_source,
            "query": ev.get("query"),
            "width": ev.get("width"),
            "height": ev.get("height"),
        })
    match_items.sort(key=lambda m: (ref_rank.get(str(m.get("reference_type")), 3), state_rank.get(str(m.get("state")), 5), -(m.get("similarity") or 0), str(m.get("detected_at") or "")))

    job_info = None
    job_collector = "logo_protection"
    if inv:
        job = (
            await session.execute(
                select(InvestigationJob).where(
                    InvestigationJob.investigation_id == inv.id,
                    InvestigationJob.collector == job_collector,
                )
            )
        ).scalar_one_or_none()
        if job is not None:
            job_info = {
                "id": str(job.id),
                "status": job.status,
                "records_processed": job.records_processed,
                "error": job.error,
                "source_meta": job.source_meta or {},
                "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            }
    return {
        "logos": [{**r, "image_url": f"/api/brand/logos/{r['id']}/image"} for r in rows(logos, exclude=("storage_uri",))],
        "matches": match_items,
        "job": job_info,
        "counts": {
            "official_logos": len(logos),
            "matches": len(match_items),
            "lookalike_matches": sum(1 for m in match_items if m.get("reference_type") == "lookalike_domain"),
            "third_party_matches": sum(1 for m in match_items if m.get("reference_type") == "third_party_brand_reference"),
            "official_matches": sum(1 for m in match_items if m.get("reference_type") == "official_domain"),
            "corroborated": sum(1 for m in match_items if m.get("state") == "Corroborated"),
            "verified": sum(1 for m in match_items if m.get("state") == "Verified"),
            "rejected": sum(1 for m in match_items if m.get("state") == "Rejected"),
            "images_checked": int(((job.source_meta or {}).get("images_checked") if job else 0) or 0),
        },
        "note": "The logo protection collector finds the official company logo and compares publicly indexed images and lookalike-domain pages with it by 64-bit perceptual hash. Similarity is not proof of counterfeiting; analyst verification is required. Public image search results are not exhaustive.",
    }


@router.get("/companies/{company_id}/stakeholders")
async def stakeholders_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    items = await _company_rows(session, Stakeholder, company_id, order_by=Stakeholder.name)
    links = []
    invs = (await session.execute(select(Investigation.id).where(Investigation.company_id == company_id).order_by(Investigation.created_at.desc()).limit(5))).scalars().all()
    if invs:
        job = (
            await session.execute(
                select(InvestigationJob).where(InvestigationJob.investigation_id.in_(invs), InvestigationJob.collector == "stakeholders").order_by(InvestigationJob.created_at.desc()).limit(1)
            )
        ).scalar_one_or_none()
        links = (job.source_meta or {}).get("links", []) if job else []
    return {"stakeholders": rows(items), "official_links": links}


@router.get("/companies/{company_id}/brand")
async def brand_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    profile = (await session.execute(select(BrandProfile).where(BrandProfile.company_id == company_id))).scalar_one_or_none()
    aliases = await _company_rows(session, BrandAlias, company_id)
    logos = await _company_rows(session, BrandLogo, company_id, order_by=BrandLogo.created_at.desc())
    candidates = await _company_rows(session, ImpersonationCandidate, company_id, order_by=ImpersonationCandidate.similarity_score.desc())
    matches = await _company_rows(session, LogoMatch, company_id, order_by=LogoMatch.detected_at.desc())
    from ..models import ImpersonationResult

    imp_results = await _company_rows(session, ImpersonationResult, company_id, order_by=ImpersonationResult.observed_at.desc())
    return {
        "profile": row(profile) if profile else None,
        "aliases": rows(aliases),
        "logos": [{**r, "image_url": f"/api/brand/logos/{r['id']}/image"} for r in rows(logos, exclude=("storage_uri",))],
        "candidates": rows(candidates),
        "logo_matches": [{**r, "image_url": f"/api/logo-matches/{r['id']}/image"} for r in rows(matches)],
        "impersonation_results": rows(imp_results),
        "counts": {
            "candidates": len(candidates),
            "resolved_candidates": sum(1 for c in candidates if (c.dns or {}).get("a")),
            "corroborated": sum(1 for c in candidates if c.state == "Corroborated"),
            "verified_impersonation": sum(1 for c in candidates if c.state == "Verified impersonation"),
            "rejected": sum(1 for c in candidates if c.state == "Rejected"),
            "logos": len(logos), "logo_matches": len(matches),
        },
    }


@router.get("/companies/{company_id}/asset-graph")
async def asset_graph(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    company = await _company(session, company_id)
    edges = await _company_rows(session, AssetRelationship, company_id, order_by=AssetRelationship.relationship)
    nodes: dict[str, dict[str, Any]] = {}

    def add_node(node_type: str, label: str, node_id: str | None = None):
        key = f"{node_type}:{label}"
        if key not in nodes:
            nodes[key] = {"id": key, "label": label, "type": node_type, "node_id": node_id}
        return key

    edge_out = []
    for e in edges:
        s = add_node(e.source_type, e.source_label, e.source_id)
        t = add_node(e.target_type, e.target_label, e.target_id)
        edge_out.append({"id": str(e.id), "source": s, "target": t, "relationship": e.relationship, "label": e.relationship.replace("_", " "), "confidence": e.confidence, "evidence": e.evidence, "source_id": e.source_id, "target_id": e.target_id})
    if not edges:
        add_node("domain", company.primary_domain, company.primary_domain)
    return {"nodes": list(nodes.values()), "edges": edge_out, "counts": {"nodes": len(nodes), "edges": len(edge_out)}}


@router.get("/companies/{company_id}/threat-map")
async def threat_map(company_id: uuid.UUID, session: Db, auth: CurrentAuth):
    await _company(session, company_id)
    events = await _company_rows(session, ThreatEvent, company_id, order_by=ThreatEvent.occurred_at.desc(), limit=500)
    ips = await _company_rows(session, IpAddress, company_id)
    infra_nodes = [
        {"ip": ip.ip, "latitude": ip.latitude, "longitude": ip.longitude, "country": ip.country, "city": ip.city, "org": ip.org_name, "asn": ip.asn, "shared_infrastructure": ip.shared_infrastructure, "sources": ip.sources}
        for ip in ips if ip.latitude is not None and ip.longitude is not None
    ]
    event_out = []
    for e in events:
        event_out.append({**row(e), "has_location": e.latitude is not None and e.longitude is not None})
    return {
        "events": event_out,
        "infrastructure": infra_nodes,
        "counts": {"events": len(event_out), "located_events": sum(1 for e in event_out if e["has_location"]), "infrastructure_nodes": len(infra_nodes)},
        "notice": "All events are stored findings from completed collections and connected sources. No live or simulated threat activity is shown. IP geolocation is approximate hosting location, not a confirmed attacker location.",
    }


@router.get("/companies/{company_id}/risk")
async def risk_tab(company_id: uuid.UUID, session: Db, auth: CurrentAuth, investigation_id: uuid.UUID | None = Query(default=None)):
    await _company(session, company_id)
    inv_id = investigation_id
    if inv_id is None:
        inv = await _latest_investigation(session, company_id)
        inv_id = inv.id if inv else None
    risk = await _latest_risk(session, company_id, inv_id) if inv_id else None
    if risk is None:
        risk = await _latest_risk(session, company_id)
    findings = []
    evidence = await _company_rows(session, Evidence, company_id, order_by=Evidence.created_at.desc(), limit=300)
    if risk is not None:
        inv_id = risk.investigation_id
    if inv_id:
        findings = await _company_rows(session, InvestigationFinding, company_id, order_by=InvestigationFinding.risk_score.desc(), limit=500)
        findings = [f for f in findings if f.investigation_id == inv_id]
    verification_counts: dict[str, int] = defaultdict(int)
    for f in findings:
        verification_counts[f.verification_state] += 1
    return {
        "risk": row(risk) if risk else None,
        "findings": rows(findings),
        "verification_counts": dict(verification_counts),
        "evidence": rows(evidence, exclude=("storage_uri",)),
        "note": "Severity, confidence, verification state and risk are separate. Risk is a deterministic rule-based summary of stored evidence, not an AI judgment.",
    }


@router.get("/companies/{company_id}/evidence")
async def company_evidence(company_id: uuid.UUID, session: Db, auth: CurrentAuth, investigation_id: uuid.UUID | None = Query(default=None)):
    if not auth.can("evidence.view"):
        raise HTTPException(status_code=403, detail="You do not have permission to view evidence.")
    await _company(session, company_id)
    stmt = select(Evidence).where(Evidence.company_id == company_id)
    if investigation_id:
        stmt = stmt.where(Evidence.investigation_id == investigation_id)
    items = (await session.execute(stmt.order_by(Evidence.created_at.desc()).limit(500))).scalars().all()
    return {"evidence": rows(items, exclude=("storage_uri",))}


@router.get("/evidence/{evidence_id}")
async def evidence_detail(evidence_id: uuid.UUID, session: Db, auth: CurrentAuth):
    if not auth.can("evidence.view"):
        raise HTTPException(status_code=403, detail="You do not have permission to view evidence.")
    ev = await session.get(Evidence, evidence_id)
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found.")
    session.add(EvidenceAccessLog(tenant_id=ev.tenant_id, evidence_id=ev.id, user_id=auth.id, action="view"))
    session.add(AuditLog(tenant_id=ev.tenant_id, user_id=auth.id, action="evidence.viewed", resource_type="evidence", resource_id=str(ev.id)))
    try:
        raw = read_artifact(ev.storage_uri)
    except Exception:
        raise HTTPException(status_code=500, detail="Evidence artifact could not be read.")
    content: Any
    excerpt = raw[:200_000]
    truncated = len(raw) > len(excerpt)
    try:
        content = json.loads(excerpt.decode("utf-8")) if not truncated else json.loads(excerpt.decode("utf-8", "ignore"))
    except Exception:
        content = excerpt.decode("utf-8", "replace")
    await session.flush()
    return {"evidence": row(ev, exclude=("storage_uri",)), "content": content, "truncated": truncated, "integrity": {"algorithm": "SHA-256", "sha256": ev.sha256, "verified_on_write": True}, "chain_of_custody": "Original artifact is stored encrypted and content-addressed. Read access is logged."}


@router.get("/evidence/{evidence_id}/raw")
async def evidence_raw(evidence_id: uuid.UUID, session: Db, auth: CurrentAuth):
    if not auth.can("evidence.view"):
        raise HTTPException(status_code=403, detail="You do not have permission to view evidence.")
    ev = await session.get(Evidence, evidence_id)
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found.")
    session.add(EvidenceAccessLog(tenant_id=ev.tenant_id, evidence_id=ev.id, user_id=auth.id, action="download_raw"))
    session.add(AuditLog(tenant_id=ev.tenant_id, user_id=auth.id, action="evidence.raw_accessed", resource_type="evidence", resource_id=str(ev.id)))
    await session.flush()
    try:
        raw = read_artifact(ev.storage_uri)
    except Exception:
        raise HTTPException(status_code=500, detail="Evidence artifact could not be read.")
    return Response(content=raw, media_type=ev.content_type, headers={"X-Content-Type-Options": "nosniff", "Content-Disposition": "inline"})


class FindingUpdate(BaseModel):
    verification_state: str


@router.patch("/findings/{finding_id}")
async def update_finding(finding_id: uuid.UUID, body: FindingUpdate, session: Db, auth: CurrentAuth):
    if not auth.can("notes.manage"):
        raise HTTPException(status_code=403, detail="You do not have permission to verify findings.")
    allowed = {"Candidate", "Observed", "Corroborated", "Verified", "Rejected"}
    if body.verification_state not in allowed:
        raise HTTPException(status_code=422, detail="Verification state must be one of: " + ", ".join(sorted(allowed)))
    finding = await session.get(InvestigationFinding, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    old = finding.verification_state
    finding.verification_state = body.verification_state
    session.add(AuditLog(tenant_id=finding.tenant_id, user_id=auth.id, action="finding.verification_updated", resource_type="finding", resource_id=str(finding.id), details={"from": old, "to": body.verification_state}))
    await session.flush()
    return row(finding)
