from __future__ import annotations

from typing import Any

from sqlalchemy import delete, select

from ...models import (
    AssetRelationship,
    Certificate,
    CompanyProfile,
    DnsRecord,
    DomainAsset,
    ImpersonationCandidate,
    Investigation,
    IpAddress,
    OpenPort,
    Repository,
    Subdomain,
    Technology,
    TechnologyCveMatch,
    ThreatEvent,
    UrlAsset,
    WebService,
)
from ..evidence import save_evidence
from ..risk import compute_company_counts, compute_risk
from .base import CollectorContext, CollectorResult, add_finding, add_relationship, add_timeline, now, upsert


async def run(ctx: CollectorContext) -> CollectorResult:
    observed = now()
    edges = 0

    subs = (await ctx.session.execute(select(Subdomain).where(Subdomain.company_id == ctx.company_id))).scalars().all()
    ips = (await ctx.session.execute(select(IpAddress).where(IpAddress.company_id == ctx.company_id))).scalars().all()
    services = (await ctx.session.execute(select(WebService).where(WebService.company_id == ctx.company_id))).scalars().all()
    techs = (await ctx.session.execute(select(Technology).where(Technology.company_id == ctx.company_id))).scalars().all()
    repos = (await ctx.session.execute(select(Repository).where(Repository.company_id == ctx.company_id))).scalars().all()
    candidates = (await ctx.session.execute(select(ImpersonationCandidate).where(ImpersonationCandidate.company_id == ctx.company_id))).scalars().all()
    vulns = (await ctx.session.execute(select(TechnologyCveMatch).where(TechnologyCveMatch.company_id == ctx.company_id))).scalars().all()
    urls = (await ctx.session.execute(select(UrlAsset).where(UrlAsset.company_id == ctx.company_id, UrlAsset.kind.in_(["api_doc", "robots", "sitemap", "document", "image"])))).scalars().all()
    certs = (await ctx.session.execute(select(Certificate).where(Certificate.company_id == ctx.company_id))).scalars().all()
    ports = (await ctx.session.execute(select(OpenPort).where(OpenPort.company_id == ctx.company_id))).scalars().all()
    ip_by_value = {ip.ip: ip for ip in ips}

    for sub in subs:
        await add_relationship(
            ctx, source_type="domain", source_id=ctx.domain, source_label=ctx.domain,
            target_type="subdomain", target_id=sub.subdomain, target_label=sub.subdomain,
            relationship="has_subdomain",
            evidence={"sources": (sub.source or "").split(","), "resolution_status": sub.resolution_status, "verification_state": sub.verification_state},
            confidence=sub.confidence or 0.7,
        )
        edges += 1
        for ip in sub.ip_addresses or []:
            await add_relationship(
                ctx, source_type="subdomain", source_id=sub.subdomain, source_label=sub.subdomain,
                target_type="ip", target_id=str(ip), target_label=str(ip),
                relationship="resolves_to", evidence={"source": sub.source, "resolution_status": sub.resolution_status}, confidence=0.9,
            )
            edges += 1

    for ip in ips:
        label = ip.asn or (f"{ip.org_name}" if ip.org_name else ip.network_prefix)
        if label:
            await add_relationship(
                ctx, source_type="ip", source_id=ip.ip, source_label=ip.ip,
                target_type="asn" if ip.asn else "organization", target_id=label, target_label=label,
                relationship="announced_by",
                evidence={"asn": ip.asn, "network_prefix": ip.network_prefix, "org": ip.org_name, "shared_infrastructure": ip.shared_infrastructure, "sources": ip.sources},
                confidence=0.85 if ip.asn else 0.65,
            )
            edges += 1

    for svc in services:
        label = f"{svc.scheme}://{svc.hostname}"
        await add_relationship(
            ctx, source_type="hostname", source_id=svc.hostname, source_label=svc.hostname,
            target_type="web_service", target_id=label, target_label=label,
            relationship="serves", evidence={"status_code": svc.status_code, "title": svc.title, "server": svc.server, "final_url": svc.final_url}, confidence=0.95,
        )
        edges += 1

    for tech in techs:
        label = f"{tech.name} {tech.version}".strip()
        await add_relationship(
            ctx, source_type="hostname", source_id=tech.hostname, source_label=tech.hostname,
            target_type="technology", target_id=label, target_label=label,
            relationship="runs_technology", evidence={"confidence": tech.confidence, "category": tech.category, "cpe": tech.cpe, "evidence": tech.evidence}, confidence=tech.confidence or 0.7,
        )
        edges += 1

    for v in vulns:
        tech_label = f"{v.product} {v.version}".strip()
        await add_relationship(
            ctx, source_type="technology", source_id=tech_label, source_label=tech_label,
            target_type="cve", target_id=v.cve_id, target_label=v.cve_id,
            relationship="matched_cve",
            evidence={"cpe": v.cpe, "cvss": v.cvss_score, "kev": v.kev, "hostname": v.hostname, "validation_state": v.validation_state},
            confidence=v.confidence or 0.75,
        )
        edges += 1

    for repo in repos:
        if repo.domain_references > 0 or (repo.meta or {}).get("official_identity_candidate"):
            await add_relationship(
                ctx, source_type="repository", source_id=repo.html_url, source_label=repo.full_name,
                target_type="domain", target_id=ctx.domain, target_label=ctx.domain,
                relationship="references_domain" if repo.domain_references > 0 else "likely_official",
                evidence={"provider": repo.provider, "url": repo.html_url, "official_identity_candidate": (repo.meta or {}).get("official_identity_candidate"), "matched_by": (repo.meta or {}).get("matched_by")},
                confidence=0.8 if (repo.meta or {}).get("official_identity_candidate") else 0.6,
            )
            edges += 1

    for c in candidates:
        if c.state in ("Candidate", "Rejected"):
            continue
        await add_relationship(
            ctx, source_type="brand_candidate", source_id=c.candidate_domain, source_label=c.candidate_domain,
            target_type="domain", target_id=ctx.domain, target_label=ctx.domain,
            relationship="lookalike_of",
            evidence={"similarity_score": c.similarity_score, "state": c.state, "indicators": c.indicators, "technique": (c.screenshot_evidence or {}).get("technique")},
            confidence=c.confidence or 0.5,
        )
        edges += 1

    for cert in certs:
        for name in (cert.san or [])[:20]:
            if name == ctx.domain or any(name == s.subdomain for s in subs):
                label = f"cert:{cert.dedupe_key[:16]}"
                await add_relationship(
                    ctx, source_type="certificate", source_id=label, source_label=label,
                    target_type="domain" if name == ctx.domain else "subdomain", target_id=name, target_label=name,
                    relationship="certificate_covers", evidence={"issuer": cert.issuer, "not_after": cert.not_after.isoformat() if cert.not_after else None, "fingerprint_sha256": cert.fingerprint_sha256}, confidence=0.95,
                )
                edges += 1

    # Rebuild open-port edges so ports no longer present after a later scan do not persist.
    await ctx.session.execute(delete(AssetRelationship).where(AssetRelationship.company_id == ctx.company_id, AssetRelationship.relationship == "exposes_port"))
    for port in ports[:40]:
        await add_relationship(
            ctx, source_type="ip", source_id=port.ip, source_label=port.ip,
            target_type="open_port", target_id=f"{port.ip}:{port.port}", target_label=f"{port.ip}:{port.port} ({port.service or 'tcp'})",
            relationship="exposes_port", evidence={"port": port.port, "service": port.service, "banner": port.banner, "protocol": port.protocol}, confidence=0.95,
        )
        edges += 1

    for u in urls[:40]:
        await add_relationship(
            ctx, source_type="hostname", source_id=u.hostname, source_label=u.hostname,
            target_type="url", target_id=u.url, target_label=u.url[:300],
            relationship="exposes_url", evidence={"kind": u.kind, "source": u.source, "status_code": u.status_code}, confidence=0.85,
        )
        edges += 1

    # Threat map: approximates hosting locations from IP geolocation. Never labelled attacker locations.
    existing_events = (await ctx.session.execute(select(ThreatEvent).where(ThreatEvent.company_id == ctx.company_id, ThreatEvent.event_type == "infrastructure_location"))).scalars().all()
    event_by_ip = {(e.meta or {}).get("ip"): e for e in existing_events}
    for ip in ips:
        if ip.latitude is None or ip.longitude is None:
            continue
        ev = event_by_ip.get(ip.ip)
        title = f"Hosting location observed for {ip.ip}"
        description = f"Approximate IP geolocation ({ip.city or 'unknown city'}, {ip.country or 'unknown country'}) for hosting address {ip.ip} ({ip.org_name or 'unknown organization'}). This is infrastructure location metadata, not an attacker location."
        meta = {"ip": ip.ip, "asn": ip.asn, "org": ip.org_name, "shared_infrastructure": ip.shared_infrastructure, "source": [s for s in ip.sources if s not in ("dns",)], "approximate": True}
        if ev:
            ev.latitude, ev.longitude, ev.country, ev.title, ev.description, ev.meta = ip.latitude, ip.longitude, ip.country, title, description, meta
        else:
            ctx.session.add(ThreatEvent(tenant_id=ctx.tenant_id, company_id=ctx.company_id, event_type="infrastructure_location", title=title, description=description, severity="info", source="RDAP / ipwho.is / ipapi.co", occurred_at=observed, latitude=ip.latitude, longitude=ip.longitude, country=ip.country, meta=meta))

    counts = await compute_company_counts(ctx.session, ctx.company_id)
    risk = await compute_risk(ctx.session, tenant_id=ctx.tenant_id, company_id=ctx.company_id, investigation_id=ctx.investigation_id)
    profile = (await ctx.session.execute(select(CompanyProfile).where(CompanyProfile.company_id == ctx.company_id))).scalar_one_or_none()
    if profile is None:
        profile = CompanyProfile(tenant_id=ctx.tenant_id, company_id=ctx.company_id, data={})
        ctx.session.add(profile)
    profile.data = {
        **(profile.data or {}),
        "counts": counts,
        "risk_score": risk["score"],
        "risk_grade": risk["grade"],
        "last_investigation_id": str(ctx.investigation_id),
        "last_investigated_at": observed.isoformat(),
    }
    inv = await ctx.session.get(Investigation, ctx.investigation_id)
    if inv:
        summary = dict(inv.summary or {})
        summary.update({"counts": counts, "risk_score": risk["score"], "risk_grade": risk["grade"], "severity_counts": risk["severity_counts"], "asset_relationships": edges})
        inv.summary = summary

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="risk_assessment",
        content=risk,
        source="DWI evidence-based risk engine v1.0",
        discovery_method="deterministic weighted scoring of stored findings and evidence",
        asset=ctx.domain,
    )
    await add_finding(
        ctx,
        collector="correlation",
        category="risk",
        title=f"Company risk score: {risk['score']}/100 (grade {risk['grade']})",
        description=risk["explanation"][:1800],
        severity="info",
        confidence=0.9,
        risk_score=0.0,
        verification_state="Observed",
        asset=ctx.domain,
        source="DWI risk engine v1.0",
        discovery_method="deterministic rule-based scoring",
        evidence_id=evidence.id,
        details={"score": risk["score"], "grade": risk["grade"], "breakdown": risk["breakdown"], "severity_counts": risk["severity_counts"]},
    )
    await add_finding(
        ctx,
        collector="correlation",
        category="attack_surface",
        title=f"Asset graph built with {edges} evidence-backed relationship(s)",
        description=f"Correlated {counts['domains']} domain(s), {counts['subdomains']} subdomain(s), {counts['ip_addresses']} IP address(es), {counts['technologies']} technology observation(s), {counts['urls']} URL(s) and {counts['repositories']} repository record(s) into one company profile.",
        severity="info",
        confidence=0.9,
        asset=ctx.domain,
        source="DWI correlation engine",
        discovery_method="entity correlation and deduplication",
        details={"relationships": edges, "counts": counts},
    )
    add_timeline(ctx, "risk_computed", f"Risk score {risk['score']} (grade {risk['grade']}) computed; asset graph has {edges} edges.")
    return CollectorResult(
        records=edges,
        source_meta={"relationships": edges, "risk_score": risk["score"], "risk_grade": risk["grade"], "counts": counts, "breakdown": risk["breakdown"]},
    )
