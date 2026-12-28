from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import (
    BrandLogo,
    BreachRecord,
    CompanyProfile,
    DarkwebFinding,
    ImpersonationCandidate,
    Investigation,
    InvestigationFinding,
    LogoMatch,
    RiskAssessment,
    SecretIndicator,
    TechnologyCveMatch,
)

STATE_FACTOR = {"Candidate": 0.5, "Observed": 0.8, "Corroborated": 0.95, "Verified": 1.0, "Verified impersonation": 1.0, "Rejected": 0.0}

CATEGORY_CAPS = {
    "web_security": 12.0,
    "tls": 14.0,
    "exposed_service": 15.0,
    "attack_surface": 10.0,
    "registration": 8.0,
    "brand": 18.0,
    "dns": 4.0,
    "repositories": 6.0,
    "public_exposure": 10.0,
    "other": 8.0,
}


def _grade(score: float) -> str:
    if score < 15:
        return "A"
    if score < 30:
        return "B"
    if score < 50:
        return "C"
    if score < 70:
        return "D"
    return "F"


async def compute_company_counts(session: AsyncSession, company_id: uuid.UUID) -> dict[str, int]:
    from ..models import (
        Certificate,
        DnsRecord,
        DomainAsset,
        IpAddress,
        LogoMatch,
        OpenPort,
        Repository,
        Stakeholder,
        Subdomain,
        Technology,
        UrlAsset,
        WebService,
    )

    async def count(model, *where):
        from sqlalchemy import func

        q = select(func.count()).select_from(model).where(model.company_id == company_id, *where)
        return int((await session.execute(q)).scalar() or 0)

    return {
        "domains": await count(DomainAsset),
        "subdomains": await count(Subdomain),
        "resolved_subdomains": await count(Subdomain, Subdomain.resolution_status == "resolved"),
        "ip_addresses": await count(IpAddress),
        "dns_records": await count(DnsRecord),
        "certificates": await count(Certificate),
        "web_services": await count(WebService),
        "open_ports": await count(OpenPort),
        "technologies": await count(Technology),
        "urls": await count(UrlAsset),
        "documents": await count(UrlAsset, UrlAsset.kind == "document"),
        "images": await count(UrlAsset, UrlAsset.kind == "image"),
        "exposure": await count(UrlAsset, UrlAsset.kind.in_(["document", "image"])),
        "repositories": await count(Repository),
        "stakeholders": await count(Stakeholder),
        "logo_matches": await count(LogoMatch),
    }


async def compute_risk(session: AsyncSession, *, tenant_id: uuid.UUID, company_id: uuid.UUID, investigation_id: uuid.UUID) -> dict[str, Any]:
    findings = (
        await session.execute(select(InvestigationFinding).where(InvestigationFinding.investigation_id == investigation_id))
    ).scalars().all()
    vulns = (
        await session.execute(select(TechnologyCveMatch).where(TechnologyCveMatch.company_id == company_id))
    ).scalars().all()
    candidates = (
        await session.execute(select(ImpersonationCandidate).where(ImpersonationCandidate.company_id == company_id))
    ).scalars().all()
    breaches = (
        await session.execute(select(BreachRecord).where(BreachRecord.company_id == company_id))
    ).scalars().all()
    darkweb = (
        await session.execute(select(DarkwebFinding).where(DarkwebFinding.company_id == company_id))
    ).scalars().all()
    secrets = (
        await session.execute(select(SecretIndicator).where(SecretIndicator.company_id == company_id))
    ).scalars().all()
    logo_matches = (
        await session.execute(select(LogoMatch).where(LogoMatch.company_id == company_id))
    ).scalars().all()

    breakdown: list[dict[str, Any]] = []
    total = 0.0

    # 1) Version-correlated vulnerabilities: top 5 matches by risk.
    if vulns:
        top_vulns = sorted(vulns, key=lambda v: (-(v.risk_score or 0), -(v.cvss_score or 0)))[:5]
        vuln_score = 0.0
        for v in top_vulns:
            cvss = v.cvss_score or 0.0
            contrib = cvss * 2.0
            if v.kev:
                contrib += 18
            if v.kev_ransomware:
                contrib += 5
            if v.exploit_available:
                contrib += 3
            contrib *= (v.confidence or 0.75)
            vuln_score += min(30.0, contrib)
        vuln_score = min(42.0, vuln_score / 2.2)
        vuln_score = round(vuln_score, 1)
        total += vuln_score
        breakdown.append({
            "factor": "correlated_vulnerabilities",
            "label": "Correlated vulnerabilities",
            "score": vuln_score,
            "max": 42,
            "evidence_count": len(vulns),
            "explanation": f"{len(vulns)} version-correlated CVE match(es). Top {len(top_vulns)} weighted by CVSS, CISA KEV, ransomware use and evidence confidence, then divided by 2.2 to avoid double counting multiple hosts.",
        })

    # 2) Evidence findings, grouped and capped by category to prevent noise inflation.
    by_cat: dict[str, list[InvestigationFinding]] = {}
    seen: set[tuple[str, str, str]] = set()
    for f in findings:
        if f.severity == "info" or (f.risk_score or 0) <= 0:
            continue
        key = (f.category, f.title, f.asset or "")
        if key in seen:
            continue
        seen.add(key)
        by_cat.setdefault(f.category, []).append(f)
    for category, items in sorted(by_cat.items()):
        cap = CATEGORY_CAPS.get(category, CATEGORY_CAPS["other"])
        raw = 0.0
        for f in sorted(items, key=lambda x: -(x.risk_score or 0))[:12]:
            state = STATE_FACTOR.get(f.verification_state, 0.75)
            raw += (f.risk_score or 0.0) * (f.confidence or 0.7) * state / 4.0
        score = round(min(cap, raw), 1)
        if score <= 0:
            continue
        total += score
        breakdown.append({
            "factor": f"findings_{category}",
            "label": f"Findings: {category.replace('_', ' ')}",
            "score": score,
            "max": cap,
            "evidence_count": len(items),
            "explanation": f"{len(items)} non-informational finding(s) in '{category}', weighted by finding risk, confidence and verification state, capped at {cap} to limit noise. Uses the top 12 findings in this category.",
        })

    # 3) Brand exposure
    brand_items = [c for c in candidates if c.state in ("Observed", "Corroborated", "Verified impersonation") and c.verified_by is None or c.state == "Verified impersonation"]
    corr = [c for c in candidates if c.state == "Corroborated"]
    verified = [c for c in candidates if c.state == "Verified impersonation"]
    brand_raw = len(corr) * 6.0 + len(verified) * 10.0
    logo_verified = [m for m in logo_matches if m.state in ("Verified", "Verified impersonation")]
    logo_corr = [m for m in logo_matches if m.state == "Corroborated"]
    brand_raw += len(logo_corr) * 3.0 + len(logo_verified) * 6.0
    if brand_raw > 0:
        brand_score = round(min(20.0, brand_raw), 1)
        total += brand_score
        breakdown.append({
            "factor": "brand_exposure",
            "label": "Brand impersonation exposure",
            "score": brand_score,
            "max": 20,
            "evidence_count": len(corr) + len(verified) + len(logo_corr) + len(logo_verified),
            "explanation": f"{len(corr)} corroborated candidate(s), {len(verified)} analyst-verified impersonation(s), {len(logo_corr)} corroborated logo match(es) and {len(logo_verified)} verified logo misuse case(s). Unverified candidates are not counted.",
        })

    # 4) Breach exposure (company-level records from connected providers)
    breach_names = {b.breach_name for b in breaches}
    if breach_names:
        breach_score = round(min(18.0, len(breach_names) * 4.0), 1)
        total += breach_score
        breakdown.append({
            "factor": "breach_exposure",
            "label": "Breach intelligence exposure",
            "score": breach_score,
            "max": 18,
            "evidence_count": len(breach_names),
            "explanation": f"{len(breaches)} breach record(s) across {len(breach_names)} breach source(s) synchronized from connected providers. A breach record is exposure, not proof of active compromise.",
        })
    dw_cred = [d for d in darkweb if d.credential_exposure]
    if dw_cred:
        dw_score = round(min(15.0, len(dw_cred) * 5.0), 1)
        total += dw_score
        breakdown.append({
            "factor": "darkweb_exposure",
            "label": "Dark Web credential exposure indicators",
            "score": dw_score,
            "max": 15,
            "evidence_count": len(dw_cred),
            "explanation": f"{len(dw_cred)} Dark Web finding(s) contain credential exposure indicators from the external collector. Content is untrusted and not treated as proof of compromise.",
        })
    if secrets:
        secret_score = round(min(12.0, len(secrets) * 4.0), 1)
        total += secret_score
        breakdown.append({
            "factor": "code_leak_exposure",
            "label": "Code leak secret indicators",
            "score": secret_score,
            "max": 12,
            "evidence_count": len(secrets),
            "explanation": f"{len(secrets)} potential secret indicator(s) found in authorized public repository searches. Secret values are masked and findings need analyst validation.",
        })

    final = round(min(100.0, total), 1)
    grade = _grade(final)
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1
    for v in vulns:
        if v.severity in severity_counts:
            severity_counts[v.severity] += 1
    explanation = (
        f"Risk score {final}/100 (grade {grade}) for this investigation, method version 1.0. "
        + (" ".join(f"{b['label']}: {b['score']} of {b['max']}." for b in breakdown) if breakdown else "No scored risk factors were found in the available evidence.")
        + " Severity, confidence and risk are separate: a finding can be high severity with only candidate-level confidence. This score is a deterministic rule-based summary of stored evidence, not an AI judgment or a prediction of compromise."
    )
    existing = (
        await session.execute(select(RiskAssessment).where(RiskAssessment.investigation_id == investigation_id))
    ).scalars().first()
    if existing:
        existing.score = final
        existing.grade = grade
        existing.severity_counts = severity_counts
        existing.breakdown = breakdown
        existing.explanation = explanation
        existing.created_at = datetime.now(timezone.utc)
        assessment = existing
    else:
        assessment = RiskAssessment(
            tenant_id=tenant_id,
            company_id=company_id,
            investigation_id=investigation_id,
            score=final,
            grade=grade,
            severity_counts=severity_counts,
            breakdown=breakdown,
            explanation=explanation,
        )
        session.add(assessment)
        await session.flush()

    profile = (await session.execute(select(CompanyProfile).where(CompanyProfile.company_id == company_id))).scalar_one_or_none()
    if profile is None:
        profile = CompanyProfile(tenant_id=tenant_id, company_id=company_id, data={})
        session.add(profile)
    profile.data = {**(profile.data or {}), "risk_score": final, "risk_grade": grade, "last_investigation_id": str(investigation_id)}
    inv = await session.get(Investigation, investigation_id)
    if inv:
        summary = dict(inv.summary or {})
        summary.update({"risk_score": final, "risk_grade": grade, "severity_counts": severity_counts})
        inv.summary = summary
    return {
        "score": final,
        "grade": grade,
        "breakdown": breakdown,
        "severity_counts": severity_counts,
        "explanation": explanation,
        "assessment_id": str(assessment.id),
    }
