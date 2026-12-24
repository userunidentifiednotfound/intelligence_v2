from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select

from ..models import (
    AssetRelationship,
    BreachRecord,
    Certificate,
    Company,
    DarkwebFinding,
    DnsRecord,
    Evidence,
    ImpersonationCandidate,
    ImpersonationResult,
    Investigation,
    InvestigationFinding,
    InvestigationJob,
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
    UrlAsset,
    WebService,
)
from .risk import compute_company_counts

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_COLORS = {"critical": "E31B23", "high": "FF6A00", "medium": "F5C451", "low": "7CC7FF", "info": "9CA3AF", "unknown": "9CA3AF"}
REL_LABELS = {
    "resolves_to": "Points to a server",
    "has_subdomain": "Has a subdomain",
    "certificate_covers": "Certificate covers a name",
    "announced_by": "Announced by a network",
    "serves": "Server serves a web app",
    "runs_technology": "Runs software",
    "matched_cve": "Matches a known weakness",
    "exposes_url": "Shows a web page",
    "uses_nameserver": "Uses a name server",
    "uses_mail_server": "Uses a mail server",
    "lookalike_of": "Looks like a brand domain",
}


def _num(value: Any) -> Any:
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, float):
        return int(value) if value.is_integer() else round(value, 2)
    return value


def _md_escape(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ").strip()


def _table(headers: list[str], rows_data: list[list[Any]]) -> str:
    if not rows_data:
        return "_None._\n"
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for r in rows_data:
        lines.append("| " + " | ".join(_md_escape(c) for c in r) + " |")
    return "\n".join(lines) + "\n"


CHART_KINDS = {"bars", "columns", "donut", "gauge", "radar", "stacked"}
BRAND_PURPLE = "7C5CE6"


def _chart_md(kind: str, title: str, rows: list[tuple]) -> str:
    kind = kind if kind in CHART_KINDS else "bars"
    out = [f"```{kind}", title]
    for row in rows:
        label = str(row[0]).replace("|", "/")
        value = _num(row[1])
        maxv = row[2] if len(row) > 2 else None
        color = row[3] if len(row) > 3 else None
        parts = [label, str(value)]
        if color:
            parts.append("" if maxv is None else str(_num(maxv)))
            parts.append(str(color).lstrip("#"))
        elif maxv is not None:
            parts.append(str(_num(maxv)))
        out.append("|".join(parts))
    out.append("```")
    return "\n".join(out) + "\n"


def _date(v: Any) -> str:
    if v is None:
        return "—"
    if isinstance(v, datetime):
        return v.date().isoformat()
    return str(v)[:10]


async def build_report(
    session,
    company: Company,
    investigation_id: uuid.UUID | None = None,
    report_type: str = "executive",
    ai_text: str | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    inv = await session.get(Investigation, investigation_id) if investigation_id else None
    if inv is not None and inv.company_id != company.id:
        inv = None
    if inv is None:
        inv = (await session.execute(select(Investigation).where(Investigation.company_id == company.id).order_by(Investigation.created_at.desc()).limit(1))).scalar_one_or_none()
    inv_id = inv.id if inv else None
    counts = await compute_company_counts(session, company.id)
    risk = None
    if inv_id:
        risk = (await session.execute(select(RiskAssessment).where(RiskAssessment.investigation_id == inv_id).order_by(RiskAssessment.created_at.desc()).limit(1))).scalar_one_or_none()
    if risk is None:
        risk = (await session.execute(select(RiskAssessment).where(RiskAssessment.company_id == company.id).order_by(RiskAssessment.created_at.desc()).limit(1))).scalar_one_or_none()

    cid = company.id
    findings: list[InvestigationFinding] = []
    jobs: list[InvestigationJob] = []
    if inv_id:
        findings = list((await session.execute(select(InvestigationFinding).where(InvestigationFinding.investigation_id == inv_id).order_by(InvestigationFinding.risk_score.desc(), InvestigationFinding.created_at.desc()))).scalars().all())
        jobs = list((await session.execute(select(InvestigationJob).where(InvestigationJob.investigation_id == inv_id))).scalars().all())
    scored = sorted([f for f in findings if f.severity != "info" and f.verification_state != "Rejected"], key=lambda f: (-(f.risk_score or 0), SEV_ORDER.get(f.severity, 9)))
    vulns = list((await session.execute(select(TechnologyCveMatch).where(TechnologyCveMatch.company_id == cid).order_by(TechnologyCveMatch.risk_score.desc()).limit(500))).scalars().all())
    candidates = list((await session.execute(select(ImpersonationCandidate).where(ImpersonationCandidate.company_id == cid).order_by(ImpersonationCandidate.similarity_score.desc()).limit(500))).scalars().all())
    notables = [c for c in candidates if c.state in ("Corroborated", "Verified impersonation")]
    logo_matches = list((await session.execute(select(LogoMatch).where(LogoMatch.company_id == cid).order_by(LogoMatch.similarity.desc()).limit(200))).scalars().all())
    imp_results = list((await session.execute(select(ImpersonationResult).where(ImpersonationResult.company_id == cid).order_by(ImpersonationResult.observed_at.desc()).limit(200))).scalars().all())
    breaches = list((await session.execute(select(BreachRecord).where(BreachRecord.company_id == cid).order_by(BreachRecord.password_exposed.desc()).limit(500))).scalars().all())
    darkweb = list((await session.execute(select(DarkwebFinding).where(DarkwebFinding.company_id == cid).order_by(DarkwebFinding.relevance_score.desc()).limit(200))).scalars().all())
    code_findings = list((await session.execute(select(RepositoryFinding).where(RepositoryFinding.company_id == cid).order_by(RepositoryFinding.observed_at.desc()).limit(200))).scalars().all())
    secrets = list((await session.execute(select(SecretIndicator).where(SecretIndicator.company_id == cid).order_by(SecretIndicator.observed_at.desc()).limit(200))).scalars().all())
    ports = list((await session.execute(select(OpenPort).where(OpenPort.company_id == cid).order_by(OpenPort.port).limit(200))).scalars().all())
    certs = list((await session.execute(select(Certificate).where(Certificate.company_id == cid).order_by(Certificate.not_after).limit(500))).scalars().all())
    techs = list((await session.execute(select(Technology).where(Technology.company_id == cid).order_by(Technology.hostname).limit(500))).scalars().all())
    subs = list((await session.execute(select(Subdomain).where(Subdomain.company_id == cid).order_by(Subdomain.subdomain).limit(1000))).scalars().all())
    dns_records = list((await session.execute(select(DnsRecord).where(DnsRecord.company_id == cid).order_by(DnsRecord.record_type, DnsRecord.domain).limit(1000))).scalars().all())
    ips = list((await session.execute(select(IpAddress).where(IpAddress.company_id == cid).order_by(IpAddress.ip).limit(500))).scalars().all())
    repos = list((await session.execute(select(Repository).where(Repository.company_id == cid).order_by(Repository.observed_at.desc()).limit(200))).scalars().all())
    web_services = list((await session.execute(select(WebService).where(WebService.company_id == cid).order_by(WebService.hostname, WebService.scheme).limit(500))).scalars().all())
    urls = list((await session.execute(select(UrlAsset).where(UrlAsset.company_id == cid).order_by(UrlAsset.kind, UrlAsset.url).limit(1000))).scalars().all())
    stakeholders = list((await session.execute(select(Stakeholder).where(Stakeholder.company_id == cid).order_by(Stakeholder.name).limit(200))).scalars().all())
    relations = list((await session.execute(select(AssetRelationship).where(AssetRelationship.company_id == cid).order_by(AssetRelationship.relationship).limit(1000))).scalars().all())
    evidence_count = int((await session.execute(select(func.count()).select_from(Evidence).where(Evidence.company_id == cid))).scalar() or 0)
    evidence_kind_rows = (await session.execute(select(Evidence.kind, func.count()).where(Evidence.company_id == cid).group_by(Evidence.kind))).all()
    evidence_by_kind = {str(k): int(v) for k, v in evidence_kind_rows}

    expired_certs = sum(1 for c in certs if c.not_after and c.not_after < now)
    expiring_certs = sum(1 for c in certs if c.not_after and 0 <= (c.not_after - now).days <= 30)
    active_certs = max(0, len(certs) - expired_certs - expiring_certs)
    severity_counts = Counter(f.severity for f in findings)
    vuln_sev = Counter((v.severity or "unknown").lower() for v in vulns)
    status = inv.status if inv else "not_started"
    risk_score = risk.score if risk else None
    risk_grade = risk.grade if risk else None
    breach_names = sorted({b.breach_name for b in breaches})
    now_iso = now.isoformat()
    technical = report_type == "technical"

    resolved_subs = sum(1 for s in subs if s.resolution_status == "resolved")
    unresolved_subs = max(0, len(subs) - resolved_subs)
    ws_hosts = sorted({w.hostname for w in web_services})
    https_hosts = sorted({w.hostname for w in web_services if w.scheme == "https"})
    http_only_hosts = [h for h in ws_hosts if h not in set(https_hosts)]
    https_services = sum(1 for w in web_services if w.scheme == "https")
    http_services = len(web_services) - https_services
    dns_type_counts = Counter((r.record_type or "OTHER").upper() for r in dns_records)
    url_kind_counts = Counter(u.kind or "page" for u in urls)
    tech_cat_counts = Counter((t.category or "uncategorized") for t in techs)
    tech_name_counts = Counter(t.name for t in techs)
    rel_counts = Counter(r.relationship for r in relations)
    candidate_state_counts = Counter(c.state or "Candidate" for c in candidates)
    logo_state_counts = Counter(m.state or "Candidate" for m in logo_matches)
    imp_type_counts = Counter(r.result_type or "mention" for r in imp_results)
    repo_official = sum(1 for r in repos if (r.meta or {}).get("official_identity_candidate"))
    ports_risky = [p for p in ports if p.port not in (80, 443, 8080, 8443)]

    title = f"{'Executive' if report_type == 'executive' else 'Technical'} Intelligence Report — {company.name}"
    lines: list[str] = []
    charts_meta: list[dict[str, Any]] = []

    def chart(title_text: str, rows: list[tuple], kind: str = "bars") -> None:
        if not rows:
            return
        kind = kind if kind in CHART_KINDS else "bars"
        charts_meta.append({
            "kind": kind,
            "title": title_text,
            "rows": [{"label": str(r[0]), "value": _num(r[1]), "max": _num(r[2]) if len(r) > 2 and r[2] is not None else None, "color": r[3] if len(r) > 3 else None} for r in rows],
        })
        lines.append(_chart_md(kind, title_text, rows))

    lines.append(f"# {title}\n")
    lines.append(_table(
        ["Report field", "Value"],
        [
            ["Company", company.name],
            ["Primary domain", company.primary_domain],
            ["Generated", now_iso],
            ["Report type", report_type.capitalize()],
            ["Investigation status", status + (f" ({inv.id})" if inv else " (no investigation on record)")],
            ["Scope mode", inv.scope_mode if inv else "—"],
            ["Evidence artifacts", evidence_count],
        ],
    ))
    lines.append("> This report contains only stored DWI records from real collections and configured providers. Empty sections mean no data was collected; they do not prove safety. Risk scores are deterministic, rule-based summaries and are not AI judgments. Charts show stored counts or scores; they are not live measurements.\n")

    # ------------------------------------------------------------- 1. Executive summary
    lines.append("## 1. Executive summary\n")
    lines.append(f"{company.name} (`{company.primary_domain}`) has **{risk_score if risk_score is not None else 'no'}** risk score" + (f" (grade **{risk_grade}**)" if risk_grade else "") + " across the stored evidence for this workspace. "
                 f"Stored assets: {counts.get('domains', 0)} domain(s), {len(subs)} subdomain(s) ({resolved_subs} resolving), {len(dns_records)} DNS record(s), {len(ips)} IP address(es), {len(certs)} certificate record(s), {len(web_services)} web service record(s), {len(techs)} technology observation(s), {len(repos)} public repository record(s), {len(urls)} URL reference(s), {len(stakeholders)} stakeholder reference(s) and {len(relations)} stored asset relationship(s).\n")
    lines.append(f"Findings in this investigation: **{len(findings)}** total — {severity_counts.get('critical', 0)} critical, {severity_counts.get('high', 0)} high, {severity_counts.get('medium', 0)} medium, {severity_counts.get('low', 0)} low, {severity_counts.get('info', 0)} informational. Version-correlated CVE matches: **{len(vulns)}** ({sum(1 for v in vulns if v.kev)} in CISA KEV). Brand candidates: **{len(candidates)}** ({candidate_state_counts.get('Corroborated', 0)} corroborated, {candidate_state_counts.get('Verified impersonation', 0)} analyst-verified). Logo matches: **{len(logo_matches)}**. Impersonation search results: **{len(imp_results)}**. Breach records: **{len(breaches)}** across {len(breach_names)} breach name(s). Dark Web findings: **{len(darkweb)}**. Public code findings: **{len(code_findings)}**. Masked secret indicators: **{len(secrets)}**. Evidence artifacts: **{evidence_count}**.\n")
    chart("Key numbers in this workspace", [
        ("Domains", counts.get("domains", 0), None, BRAND_PURPLE),
        ("Subdomains", len(subs), None, "38BDF8"),
        ("Resolved subs", resolved_subs, None, "34D399"),
        ("DNS records", len(dns_records), None, "2DD4BF"),
        ("IP addresses", len(ips), None, "7CC7FF"),
        ("Certificates", len(certs), None, "FACC15"),
        ("Web services", len(web_services), None, "FF6A00"),
        ("Technologies", len(techs), None, "C084FC"),
        ("Repositories", len(repos), None, "FB7185"),
        ("URLs", len(urls), None, "94A3B8"),
        ("Evidence", evidence_count, None, "A78BFA"),
    ], "columns")
    if scored:
        top = scored[0]
        lines.append(f"The highest weighted finding is **{top.title}** (severity {top.severity}, confidence {int((top.confidence or 0) * 100)}%, verification: {top.verification_state}, asset `{top.asset or 'n/a'}`).\n")
    else:
        lines.append("No non-informational findings are stored for this investigation. Check the collector coverage section below before treating this as a clean result.\n")
    if ai_text:
        lines.append("\n### AI-assisted analysis\n")
        lines.append("> The following text was generated by the configured AI model from a structured summary of stored data. It is analytical assistance, not verified fact. Verify claims against the evidence sections.\n")
        lines.append(ai_text.strip() + "\n")

    # ------------------------------------------------------------- 2. Risk assessment
    lines.append("## 2. Risk assessment\n")
    if risk:
        lines.append(f"**Score:** {risk.score}/100 — **Grade:** {risk.grade} — **Method version:** {risk.method_version}\n")
        score_val = float(risk.score or 0)
        chart("Overall risk score (0 to 100)", [("Risk score", score_val, 100, "E31B23" if score_val >= 80 else "FF6A00" if score_val >= 60 else "F5C451" if score_val >= 40 else "7CC7FF" if score_val >= 20 else "34D399")], "gauge")
        breakdown = risk.breakdown or []
        if breakdown:
            factor_rows = []
            for b in breakdown:
                mx = float(b.get("max") or 0)
                sc = float(b.get("score") or 0)
                factor_rows.append((b.get("label") or "Factor", sc, mx, BRAND_PURPLE))
            chart("Risk score by factor", factor_rows, "radar" if len(factor_rows) >= 3 else "bars")
            lines.append(_table(["Factor", "Score", "Cap", "Evidence items", "Note"], [[b.get("label"), b.get("score"), b.get("max"), b.get("evidence_count"), b.get("note") or "—"] for b in breakdown]))
        chart("Findings by severity", [
            (sev.capitalize(), severity_counts.get(sev, 0), None, SEV_COLORS.get(sev, "9CA3AF"))
            for sev in ("critical", "high", "medium", "low", "info")
        ], "donut")
        lines.append(f"\n{risk.explanation}\n")
    else:
        lines.append("_No risk assessment has been computed. Run an investigation through the correlation collector._\n")

    # ------------------------------------------------------------- 3. Priority findings
    lines.append("## 3. Priority findings\n")
    lines.append(f"Scored (non-informational, non-rejected) findings: **{len(scored)}** of **{len(findings)}** total for this investigation.\n")
    if scored:
        shown = scored[: (60 if technical else 20)]
        lines.append(_table(["Severity", "Title", "Category", "Asset", "Confidence", "Verification", "Risk"], [[f.severity.upper(), f.title, f.category or "—", f.asset or "—", f"{int((f.confidence or 0) * 100)}%", f.verification_state, f.risk_score] for f in shown]))
        if len(scored) > len(shown):
            lines.append(f"\n_Showing the top {len(shown)} of {len(scored)} scored findings, ordered by risk score._\n")
    else:
        lines.append("_No scored findings in stored data._\n")
    if technical:
        info_or_other = [f for f in findings if f not in scored]
        if info_or_other:
            lines.append("### Informational and remaining findings\n")
            lines.append(_table(["Severity", "Title", "Category", "Asset", "Verification", "Risk"], [[f.severity.upper(), f.title, f.category or "—", f.asset or "—", f.verification_state, f.risk_score] for f in info_or_other[:120]]))

    # ------------------------------------------------------------- 4. Assets and internet footprint
    lines.append("## 4. Assets and internet footprint\n")
    chart("Internet footprint", [
        ("Domains", counts.get("domains", 0), None, BRAND_PURPLE),
        ("Subdomains", len(subs), None, "38BDF8"),
        ("Resolved subdomains", resolved_subs, None, "34D399"),
        ("DNS records", len(dns_records), None, "2DD4BF"),
        ("IP addresses", len(ips), None, "7CC7FF"),
        ("Certificates", len(certs), None, "FACC15"),
        ("Web services", len(web_services), None, "FF6A00"),
        ("URLs", len(urls), None, "94A3B8"),
        ("Stakeholders", len(stakeholders), None, "A78BFA"),
    ])
    if subs:
        chart("Subdomain resolution", [("Resolved (active in DNS)", resolved_subs, None, "34D399"), ("Not resolved (inactive)", unresolved_subs, None, "9CA3AF")], "stacked")
        lines.append(f"Subdomains: **{len(subs)}** discovered; **{resolved_subs}** resolve in DNS and **{unresolved_subs}** do not. A discovered name that does not resolve can still be a certificate entry or a future asset.\n")
        if technical:
            lines.append("### Subdomains\n")
            lines.append(_table(["Subdomain", "Resolution", "HTTP", "IP addresses", "Classification", "Confidence", "Verification"], [[s.subdomain, s.resolution_status, s.http_status if s.http_status is not None else "—", ", ".join(s.ip_addresses or []) or "—", s.classification or "—", f"{int((s.confidence or 0) * 100)}%", s.verification_state] for s in subs[:150]]))
            if len(subs) > 150:
                lines.append(f"_Showing the first 150 of {len(subs)} subdomains._\n")
    else:
        lines.append("_No subdomains stored for this company._\n")

    if dns_records:
        chart("DNS records by type", [(k, v, None, None) for k, v in dns_type_counts.most_common(10)], "donut")
        lines.append("DNS record types: " + ", ".join(f"**{k}** {v}" for k, v in dns_type_counts.most_common()) + ".\n")
        if technical:
            lines.append("### DNS records\n")
            lines.append(_table(["Type", "Name", "Value", "TTL", "Resolver", "Source"], [[r.record_type, r.domain, (r.value or "")[:220], r.ttl if r.ttl is not None else "—", r.resolver or "—", r.source or "—"] for r in dns_records[:100]]))
            if len(dns_records) > 100:
                lines.append(f"_Showing the first 100 of {len(dns_records)} DNS records._\n")
    else:
        lines.append("_No DNS records stored._\n")

    if ips:
        chart("IP addresses by hosting", [(k, v, None, "7CC7FF") for k, v in Counter((i.org_name or i.isp or "Unknown hosting") for i in ips).most_common(8)])
        shared_ips = sum(1 for i in ips if i.shared_infrastructure)
        lines.append(f"IP addresses: **{len(ips)}**; flagged as shared or cloud infrastructure: **{shared_ips}**. IP geolocation is approximate and does not prove ownership.\n")
        if technical:
            lines.append("### IP addresses\n")
            lines.append(_table(["IP", "ASN", "Organization", "Location", "Shared", "Reverse DNS"], [[i.ip, i.asn or "—", i.org_name or i.isp or "—", ", ".join(x for x in (i.city, i.country) if x) or "—", "Yes" if i.shared_infrastructure else "No", i.reverse_dns or "—"] for i in ips[:100]]))
            if len(ips) > 100:
                lines.append(f"_Showing the first 100 of {len(ips)} IP addresses._\n")

    if urls:
        chart("Web addresses by kind", [(k, v, None, None) for k, v in url_kind_counts.most_common(10)], "columns")
        lines.append(f"URL references stored: **{len(urls)}** (" + ", ".join(f"{k}: {v}" for k, v in url_kind_counts.most_common(8)) + ").\n")
        if technical:
            lines.append("### URL sample\n")
            lines.append(_table(["URL", "Kind", "Status", "Host", "Source"], [[u.url[:220], u.kind, u.status_code if u.status_code is not None else "—", u.hostname, u.source or "—"] for u in urls[:80]]))
    else:
        lines.append("_No URL references stored._\n")

    # ------------------------------------------------------------- 5. Web services, technologies and certificates
    lines.append("## 5. Web services, technologies and certificates\n")
    lines.append(f"Web services probed: **{len(web_services)}** across **{len(ws_hosts)}** host(s). HTTPS hosts: **{len(https_hosts)}**; HTTP-only hosts: **{len(http_only_hosts)}**. Open TCP ports from authorized scans: **{len(ports)}**" + (" (" + ", ".join(sorted({f"{p.ip}:{p.port}" for p in ports})[:30]) + ")" if ports else "") + ".\n")
    chart("Web service security", [
        ("Hosts with HTTPS", len(https_hosts), None, "34D399"),
        ("Hosts with HTTP only", len(http_only_hosts), None, "F5C451"),
    ], "stacked")
    if web_services and technical:
        lines.append("### Web services\n")
        ws_rows = []
        for s in web_services[:120]:
            tls = s.tls or {}
            tls_label = "valid" if tls.get("valid") else "expired" if tls.get("expired") else (str(tls.get("error") or "not checked"))[:60]
            ws_rows.append([s.url[:220], s.status_code if s.status_code is not None else "—", s.scheme.upper(), s.server or "—", tls_label, (s.title or "—")[:100]])
        lines.append(_table(["URL", "Status", "Scheme", "Server", "TLS", "Page title"], ws_rows))
        if len(web_services) > 120:
            lines.append(f"_Showing the first 120 of {len(web_services)} web service records._\n")
    if ports:
        chart("Open ports by service", [(name, v, None, "94A3B8") for name, v in Counter((p.service or f"port {p.port}") for p in ports).most_common(10)])
        if technical:
            lines.append("### Open ports\n")
            lines.append(_table(["IP", "Port", "Protocol", "State", "Service", "Banner"], [[p.ip, p.port, p.protocol, p.state, p.service or "unknown", (p.banner or "—")[:90]] for p in ports[:80]]))

    lines.append(f"Certificate records: **{len(certs)}**; expired: **{expired_certs}**; expiring within 30 days: **{expiring_certs}**; active for more than 30 days: **{active_certs}**.\n")
    if certs:
        chart("Certificate expiry", [("Expired", expired_certs, None, "E31B23"), ("Expiring in 30 days", expiring_certs, None, "FF6A00"), ("Valid beyond 30 days", active_certs, None, "34D399")], "donut")
        if technical:
            lines.append("### Certificates\n")
            lines.append(_table(["Subject", "Issuer", "Valid from", "Valid until", "Status", "Source"], [[(c.subject or "—")[:120], (c.issuer or "—")[:120], _date(c.not_before), _date(c.not_after), c.status, c.source] for c in certs[:80]]))
            if len(certs) > 80:
                lines.append(f"_Showing the first 80 of {len(certs)} certificates._\n")
    else:
        lines.append("_No certificate records stored._\n")

    if techs:
        chart("Top software categories (by host observation)", [(k, v, None, None) for k, v in tech_cat_counts.most_common(10)], "columns")
        chart("Top technologies (by host observation)", [(k, v, None, None) for k, v in tech_name_counts.most_common(10)], "bars")
        lines.append(f"Technology observations: **{len(techs)}** across **{len({t.hostname for t in techs})}** host(s).\n")
        tech_limit = 150 if technical else 30
        lines.append("### Observed technologies\n")
        lines.append(_table(["Host", "Technology", "Version", "Category", "CPE", "Confidence"], [[t.hostname, t.name, t.version or "not observed", t.category or "—", t.cpe or "—", f"{int((t.confidence or 0) * 100)}%"] for t in techs[:tech_limit]]))
        if len(techs) > tech_limit:
            lines.append(f"_Showing the first {tech_limit} of {len(techs)} technology observations._\n")
    else:
        lines.append("_No technology observations stored._\n")

    # ------------------------------------------------------------- 6. Vulnerability exposure
    lines.append("## 6. Vulnerability exposure\n")
    if vulns:
        kev_count = sum(1 for v in vulns if v.kev)
        exploit_count = sum(1 for v in vulns if v.exploit_available)
        chart("CVE matches by severity", [
            ("Critical", vuln_sev.get("critical", 0), None, "E31B23"),
            ("High", vuln_sev.get("high", 0), None, "FF6A00"),
            ("Medium", vuln_sev.get("medium", 0), None, "F5C451"),
            ("Low", vuln_sev.get("low", 0), None, "7CC7FF"),
            ("Unknown", vuln_sev.get("unknown", 0), None, "9CA3AF"),
        ], "donut")
        chart("Exploit context", [("Total CVE matches", len(vulns), None, BRAND_PURPLE), ("Listed in CISA KEV", kev_count, None, "E31B23"), ("Exploit metadata referenced", exploit_count, None, "FB7185")], "columns")
        lines.append(f"Version-correlated CVE matches: **{len(vulns)}** ({len({v.cve_id for v in vulns})} unique CVE IDs); in CISA KEV: **{kev_count}**; exploit metadata referenced: **{exploit_count}**.\n")
        vshow = vulns[: (60 if technical else 20)]
        lines.append(_table(["CVE", "Product / version", "Host", "CVSS", "Severity", "KEV", "Risk", "Validation"], [[v.cve_id, f"{v.product} {v.version}", v.hostname, v.cvss_score if v.cvss_score is not None else "n/a", v.severity, "Yes" if v.kev else "No", v.risk_score, v.validation_state] for v in vshow]))
        if len(vulns) > len(vshow):
            lines.append(f"_Showing the top {len(vshow)} of {len(vulns)} CVE matches ordered by risk score._\n")
        lines.append("CPE matches come from exact versioned NVD queries. Confirm running builds and backported patches before treating a match as exploitable.\n")
    else:
        lines.append("_No version-correlated CVE matches are stored. This can mean no versioned CPE-mapped technology was observed, vulnerability correlation did not run, or NVD returned no matches._\n")

    # ------------------------------------------------------------- 7. Brand and impersonation exposure
    lines.append("## 7. Brand and impersonation exposure\n")
    lines.append(f"Lookalike candidates evaluated: **{len(candidates)}**. Corroborated: **{candidate_state_counts.get('Corroborated', 0)}**. Analyst-verified impersonation: **{candidate_state_counts.get('Verified impersonation', 0)}**. Rejected: **{candidate_state_counts.get('Rejected', 0)}**. Logo matches: **{len(logo_matches)}**. Impersonation search results: **{len(imp_results)}**.\n")
    if candidates:
        chart("Brand candidate verification states", [
            ("Candidate", candidate_state_counts.get("Candidate", 0), None, "9CA3AF"),
            ("Observed", candidate_state_counts.get("Observed", 0), None, "7CC7FF"),
            ("Corroborated", candidate_state_counts.get("Corroborated", 0), None, "F5C451"),
            ("Verified impersonation", candidate_state_counts.get("Verified impersonation", 0), None, "E31B23"),
            ("Rejected", candidate_state_counts.get("Rejected", 0), None, "34D399"),
        ], "donut")
    if logo_matches or imp_results:
        chart("Brand exposure signals", [
            ("Logo matches", len(logo_matches), None, "FB7185"),
            ("Impersonation search results", len(imp_results), None, "FF8A4C"),
            ("Suspected lookalike accounts", imp_type_counts.get("suspected_lookalike_account", 0), None, "F5C451"),
            ("Suspected scam mentions", imp_type_counts.get("suspected_scam_mention", 0), None, "E31B23"),
        ], "bars")
    if notables:
        lines.append("### Corroborated or verified brand candidates\n")
        lines.append(_table(["Candidate", "State", "Similarity", "Confidence", "Indicators"], [[c.candidate_domain, c.state, c.similarity_score, c.confidence, ", ".join(c.indicators or [])[:160]] for c in notables[: (30 if technical else 12)]]))
        lines.append("\nSimilarity and page indicators are not proof of fraud unless an analyst has verified the candidate.\n")
    if logo_matches:
        lines.append("### Logo matches\n")
        lines.append(_table(["State", "Similarity", "Detection source", "Source page"], [[m.state, f"{int((m.similarity or 0) * 100)}%", m.detection_source, (m.source_url or "—")[:140]] for m in logo_matches[: (30 if technical else 10)]]))
    if imp_results and technical:
        lines.append("### Impersonation search results\n")
        lines.append(_table(["Source", "Handle or name", "Result type", "Verification", "Confidence", "URL"], [[r.source, r.handle_or_name, r.result_type, r.verification_state, f"{int((r.confidence or 0) * 100)}%", (r.url or "—")[:120]] for r in imp_results[:60]]))
    if not (notables or logo_matches or imp_results):
        lines.append("_No corroborated or verified brand impersonation candidates, logo matches or impersonation search results are stored._\n")

    # ------------------------------------------------------------- 8. Breach, Dark Web and code leak exposure
    lines.append("## 8. Breach, Dark Web and code leak exposure\n")
    exposure_rows = [
        ("Breach records", len(breaches), None, "FF6A00"),
        ("Password-exposed records", sum(1 for b in breaches if b.password_exposed), None, "E31B23"),
        ("Dark Web findings", len(darkweb), None, "FB7185"),
        ("Credential exposure indicators", sum(1 for d in darkweb if d.credential_exposure), None, "F43F5E"),
        ("Public code findings", len(code_findings), None, "FACC15"),
        ("Secret indicators (masked)", len(secrets), None, "F59E0B"),
    ]
    if any(r[1] for r in exposure_rows):
        chart("External exposure signals", exposure_rows, "columns")
    if breaches:
        by_name = Counter(b.breach_name for b in breaches)
        chart("Breach records by breach name", [(k, v, None, None) for k, v in by_name.most_common(10)], "bars")
        lines.append(f"Breach records: **{len(breaches)}** across source(s): {', '.join(breach_names[:20])}. Records with password exposure indicator: **{sum(1 for b in breaches if b.password_exposed)}**. Identifier values are omitted from the report; authorized users can review them in the Breach Intelligence dashboard. Password material is never stored.\n")
        lines.append("### Breaches\n")
        breach_rows = [[name, cnt, sum(1 for b in breaches if b.breach_name == name and b.password_exposed), ", ".join(sorted({b.provider for b in breaches if b.breach_name == name}))] for name, cnt in by_name.most_common(40 if technical else 10)]
        lines.append(_table(["Breach", "Records", "Password exposed", "Providers"], breach_rows))
    else:
        lines.append("_No breach records are stored. A provider may be not connected, or no exposures were returned._\n")
    if darkweb:
        lines.append(f"Dark Web findings: **{len(darkweb)}**; credential exposure indicators: **{sum(1 for d in darkweb if d.credential_exposure)}**.\n")
        lines.append(_table(["Classification", "Relevance", "Confidence", "Credential exposure", "Title (untrusted content)"], [[d.classification, d.relevance_score, d.confidence, "Yes" if d.credential_exposure else "No", (d.title or "")[:120]] for d in darkweb[: (20 if technical else 8)]]))
        lines.append("\nDark Web titles come from untrusted external content and are shown as data only. They do not prove compromise.\n")
    else:
        lines.append("_No Dark Web findings are stored. No Dark Web collector is connected unless the Intelligence hub shows an online worker._\n")
    if code_findings or secrets:
        lines.append(f"Public code findings: **{len(code_findings)}**; masked secret indicators: **{len(secrets)}** (values never stored or displayed).\n")
        if code_findings:
            lines.append("### Code leak findings\n")
            lines.append(_table(["Repository", "File", "Type", "Title", "Confidence", "Verification"], [[f.repository_full_name, f.file_path or "—", f.finding_type, f.title, f"{int((f.confidence or 0) * 100)}%", f.verification_state] for f in code_findings[: (40 if technical else 10)]]))
        if secrets:
            lines.append("### Masked secret indicators\n")
            lines.append(_table(["Secret type", "Masked value", "File", "Detection source", "Confidence", "Remediation"], [[s.secret_type, s.masked_value, s.file_path or "—", s.detection_source, f"{int((s.confidence or 0) * 100)}%", (s.remediation or "—")[:140]] for s in secrets[: (40 if technical else 10)]]))
    else:
        lines.append("_No code leak findings are stored. A GitHub token is required for code search._\n")

    # ------------------------------------------------------------- 9. Public repositories and stakeholders
    lines.append("## 9. Public repositories and stakeholders\n")
    lines.append(f"Public repositories: **{len(repos)}** (official-identity candidates: **{repo_official}**). Stakeholder references: **{len(stakeholders)}**. Official links are listed in the workspace Stakeholders tab when collected.\n")
    if repos or stakeholders:
        chart("Public footprint", [("Repositories", len(repos), None, "FACC15"), ("Official-org candidates", repo_official, None, "34D399"), ("Stakeholder references", len(stakeholders), None, "A78BFA")], "columns")
    if repos:
        if technical:
            lines.append("### Repositories\n")
            lines.append(_table(["Repository", "Provider", "Language", "Visibility", "Last pushed", "Official candidate"], [[r.full_name, r.provider, r.language or "—", r.visibility, _date(r.last_pushed_at), "Yes" if (r.meta or {}).get("official_identity_candidate") else "No"] for r in repos[:80]]))
        else:
            lines.append("### Repository sample\n")
            lines.append(_table(["Repository", "Provider", "Language", "Visibility"], [[r.full_name, r.provider, r.language or "—", r.visibility] for r in repos[:20]]))
    if stakeholders:
        lines.append("### Stakeholder references\n")
        lines.append(_table(["Name", "Title", "Role", "Source", "Confidence", "Verification"], [[s.name, s.title or "—", s.role or "—", s.source, f"{int((s.confidence or 0) * 100)}%", s.verification_state] for s in stakeholders[: (60 if technical else 15)]]))

    # ------------------------------------------------------------- 10. Asset relationships (asset map)
    lines.append("## 10. Asset map and relationships\n")
    if relations:
        lines.append(f"Stored asset relationships: **{len(relations)}** across **{len(rel_counts)}** relationship type(s). These links come from stored evidence and show how assets connect; they do not prove ownership.\n")
        chart("How assets connect (relationship types)", [(REL_LABELS.get(k, k.replace('_', ' ').capitalize()), v, None, None) for k, v in rel_counts.most_common(10)], "bars")
        lines.append(_table(["Relationship", "Count", "Example pair"], [[REL_LABELS.get(k, k), v, " → ".join(next(([r.source_label, r.target_label] for r in relations if r.relationship == k), ["", ""]))] for k, v in rel_counts.most_common()]))
        if technical:
            lines.append("### Relationship sample\n")
            lines.append(_table(["Source", "Relationship", "Target", "Confidence"], [[(r.source_label or "")[:100], REL_LABELS.get(r.relationship, r.relationship), (r.target_label or "")[:100], f"{int((r.confidence or 0) * 100)}%"] for r in relations[:120]]))
            if len(relations) > 120:
                lines.append(f"_Showing the first 120 of {len(relations)} stored relationships._\n")
    else:
        lines.append("_No asset relationships are stored. Run an investigation and let the correlation collector finish._\n")

    # ------------------------------------------------------------- 11. Recommendations
    lines.append("## 11. Recommendations\n")
    recs: list[str] = []
    if any(v.kev for v in vulns):
        recs.append("Prioritize patching or mitigating CVE matches that appear in CISA KEV, starting with internet-facing hosts. Validate vendor advisories and backported fixes with the asset owner.")
    if vulns:
        recs.append("Review all version-correlated CVE matches, confirm the actual running build, and apply vendor updates. A CPE match is not an exploit test.")
    if http_only_hosts:
        recs.append("Enable HTTPS on hosts that answer only over HTTP, redirect HTTP traffic to HTTPS, and use a valid certificate on each host: " + ", ".join(http_only_hosts[:12]) + ".")
    if ports_risky:
        recs.append("Restrict non-web open ports to required networks or VPN, and confirm strong authentication and patching on each exposed service: " + ", ".join(sorted({f"{p.ip}:{p.port}" for p in ports_risky})[:12]) + ".")
    if any(f.category == "web_security" for f in findings):
        recs.append("Implement the missing HTTP security headers reported in the findings (HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy). These are hardening steps, not breach indicators.")
    if expiring_certs or expired_certs:
        recs.append("Renew certificates expiring within 30 days and replace expired certificates on active endpoints.")
    if notables:
        recs.append("Review corroborated brand impersonation candidates, confirm ownership with the brand team, and escalate verified cases through takedown or legal processes. Do not contact suspects from corporate accounts.")
    if logo_matches:
        recs.append("Review stored logo similarity matches and confirm with the brand team whether each image is an official asset or misuse. A similarity score is not proof of counterfeiting.")
    if breaches:
        recs.append("Notify affected account holders out of band, force credential resets for exposed accounts, and check for reuse. Do not test or use any exposed credential.")
    if secrets:
        recs.append("Validate each masked secret indicator, revoke and rotate any live credential, and purge it from repository history.")
    if darkweb:
        recs.append("Review Dark Web findings for context and validate credential-exposure indicators against breach and identity monitoring data. Treat page content as untrusted.")
    if resolved_subs and len(subs) > 15:
        recs.append("Review the full subdomain inventory with the asset owner and retire subdomains that are no longer needed. Many forgotten subdomains can raise the attack surface.")
    not_run = [j.collector for j in jobs if j.status in ("failed", "not_configured", "cancelled")]
    if not_run:
        recs.append("Review collectors that failed or were not run before drawing final conclusions: " + ", ".join(sorted(not_run)) + ".")
    if not recs:
        recs.append("No specific remediation is derived from the current stored evidence. Expand collection coverage and validate the result with the asset owner.")
    for i, r in enumerate(recs, 1):
        lines.append(f"{i}. {r}")
    lines.append("")

    # ------------------------------------------------------------- 12. Collection coverage and provenance
    lines.append("## 12. Collection coverage and provenance\n")
    if jobs:
        job_status_counts = Counter(j.status for j in jobs)
        chart("Collector outcomes", [
            ("Completed", job_status_counts.get("completed", 0), None, "34D399"),
            ("Partial", job_status_counts.get("partial", 0), None, "F5C451"),
            ("Failed", job_status_counts.get("failed", 0), None, "E31B23"),
            ("Not configured", job_status_counts.get("not_configured", 0), None, "9CA3AF"),
            ("Cancelled", job_status_counts.get("cancelled", 0), None, "6B7280"),
            ("Pending or running", job_status_counts.get("pending", 0) + job_status_counts.get("running", 0), None, "7CC7FF"),
        ], "donut")
        lines.append(_table(["Collector", "Status", "Records", "Attempts", "Detail"], [[j.collector, j.status, j.records_processed, j.attempt, (j.error or "—")[:160]] for j in jobs]))
    else:
        lines.append("_No investigation jobs are recorded._\n")
    if evidence_by_kind:
        chart("Evidence artifacts by kind", [(k.replace("_", " ").capitalize(), v, None, None) for k, v in sorted(evidence_by_kind.items(), key=lambda kv: -kv[1])[:12]], "bars")
    lines.append(f"Evidence artifacts stored for this company: **{evidence_count}**. Each artifact is encrypted at rest, content-addressed with SHA-256, and access-logged. Evidence references appear on findings in the workspace.\n")
    lines.append(f"\n_Method: findings, assets, charts and risk are derived from stored collection records only. Report generated at {now_iso} by DWI._\n")

    content_json = {
        "branding": {"product": "DWI", "name": "DWI — Dark Web Intelligence", "logo": "dwi-logo.svg", "accent": BRAND_PURPLE},
        "company": {"id": str(company.id), "name": company.name, "primary_domain": company.primary_domain},
        "investigation_id": str(inv.id) if inv else None,
        "investigation_status": status,
        "scope_mode": inv.scope_mode if inv else None,
        "generated_at": now_iso,
        "report_type": report_type,
        "risk": {"score": risk_score, "grade": risk_grade, "breakdown": (risk.breakdown if risk else [])},
        "counts": counts,
        "severity_counts": dict(severity_counts),
        "charts": charts_meta,
        "top_findings": [{"id": str(f.id), "title": f.title, "severity": f.severity, "asset": f.asset, "confidence": f.confidence, "verification_state": f.verification_state, "risk_score": f.risk_score} for f in scored[:50]],
        "vulnerabilities": [{"cve_id": v.cve_id, "product": v.product, "version": v.version, "hostname": v.hostname, "cvss": v.cvss_score, "severity": v.severity, "kev": v.kev, "risk_score": v.risk_score} for v in vulns[:100]],
        "brand": {
            "candidates": len(candidates), "corroborated": candidate_state_counts.get("Corroborated", 0),
            "verified_impersonation": candidate_state_counts.get("Verified impersonation", 0), "state_counts": dict(candidate_state_counts),
            "logo_matches": len(logo_matches), "logo_states": dict(logo_state_counts), "impersonation_results": len(imp_results),
            "notables": [{"domain": c.candidate_domain, "state": c.state, "similarity": c.similarity_score} for c in notables[:20]],
        },
        "breach": {"records": len(breaches), "breach_names": breach_names, "password_exposed_records": sum(1 for b in breaches if b.password_exposed)},
        "darkweb": {"findings": len(darkweb), "credential_exposure_indicators": sum(1 for d in darkweb if d.credential_exposure), "titles": [(d.title or "")[:160] for d in darkweb[:10]]},
        "code_leak": {"findings": len(code_findings), "secret_indicators": len(secrets)},
        "subdomains": {"total": len(subs), "resolved": resolved_subs, "unresolved": unresolved_subs},
        "dns": {"records": len(dns_records), "by_type": dict(dns_type_counts)},
        "web_services": {"total": len(web_services), "hosts": len(ws_hosts), "https_hosts": len(https_hosts), "http_only_hosts": len(http_only_hosts), "https_records": https_services, "http_records": http_services},
        "certificates": {"total": len(certs), "expired": expired_certs, "expiring_30_days": expiring_certs, "active": active_certs},
        "technologies": {"observations": len(techs), "hosts": len({t.hostname for t in techs}), "categories": dict(tech_cat_counts), "top": dict(tech_name_counts.most_common(15))},
        "assets": {"relationships": len(relations), "relationship_counts": dict(rel_counts), "ips": len(ips), "shared_ips": sum(1 for i in ips if i.shared_infrastructure), "urls": len(urls), "url_kinds": dict(url_kind_counts), "ports": len(ports)},
        "repositories": {"total": len(repos), "official_candidates": repo_official},
        "stakeholders": {"total": len(stakeholders)},
        "evidence_by_kind": evidence_by_kind,
        "recommendations": recs,
        "collectors": [{"collector": j.collector, "status": j.status, "records": j.records_processed, "error": j.error} for j in jobs],
        "evidence_artifacts": evidence_count,
        "ai_assisted": bool(ai_text),
    }
    return {"title": title, "content_markdown": "\n".join(lines), "content_json": content_json, "ai_assisted": bool(ai_text)}
