from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from bs4 import BeautifulSoup
from sqlalchemy import select

from ...models import ImpersonationCandidate, ThreatEvent
from ..brand_similarity import generate_candidates, similarity_score
from ..evidence import save_evidence
from ..http_safe import FetchError, UnsafeTargetError, safe_request, tls_metadata
from ..network_intel import LookupError_, ip_geolocation, rdap_domain, resolve_ips
from .base import CollectorContext, CollectorResult, add_finding, add_timeline, now, upsert

LOGIN_TERMS = ("sign in", "log in", "login", "password", "forgot password", "verify your account", "account verification")
PAYMENT_TERMS = ("credit card", "card number", "billing", "payment", "cvv", "bank account", "wire transfer", "invoice")
SUSPICIOUS_TECHNIQUES = {"character_substitution", "character_omission", "character_insertion", "hyphenation", "homoglyph_ascii", "combosquat", "unicode_homoglyph"}


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


async def run(ctx: CollectorContext) -> CollectorResult:
    observed = now()
    candidates = generate_candidates(ctx.domain)
    if not candidates:
        return CollectorResult(records=0, source_meta={"candidates": 0, "note": "No candidate variants passed the similarity threshold."})

    sem = asyncio.Semaphore(10)

    async def dns_check(c: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        async with sem:
            try:
                ips = await asyncio.wait_for(resolve_ips(c["candidate_domain"]), timeout=9)
            except Exception:
                ips = []
            return c, ips

    dns_results = await asyncio.gather(*(dns_check(c) for c in candidates))
    resolved_pairs = [(c, ips) for c, ips in dns_results if ips]

    # Company infrastructure for comparison (shared hosting must not be treated as ownership).
    from ...models import IpAddress

    company_ips = {row.ip for row in (await ctx.session.execute(select(IpAddress).where(IpAddress.company_id == ctx.company_id))).scalars().all()}
    company_orgs = {(row.org_name or "").lower() for row in (await ctx.session.execute(select(IpAddress).where(IpAddress.company_id == ctx.company_id))).scalars().all() if row.org_name}

    existing_rows = (await ctx.session.execute(select(ImpersonationCandidate).where(ImpersonationCandidate.company_id == ctx.company_id))).scalars().all()
    existing_map = {row.candidate_domain: row for row in existing_rows}

    active = ctx.scope_mode == "active"
    enriched: list[dict[str, Any]] = []

    async def enrich(c: dict[str, Any], ips: list[str]) -> dict[str, Any]:
        data: dict[str, Any] = {"dns": {"a": ips, "aaaa": [ip for ip in ips if ":" in ip]}, "rdap": {}, "certificate": {}, "hosting": {}, "title": None, "page_url": None, "screenshot_evidence": {}, "indicators": [c["technique"]], "state": "Observed", "confidence": 0.5, "active_checked": False}
        if c.get("is_punycode") or c["technique"] == "unicode_homoglyph":
            data["indicators"].append("idna_punycode")
        same_ip = [ip for ip in ips if ip in company_ips]
        if same_ip:
            data["indicators"].append("same_ip_as_company")
        # RDAP (bounded to resolved candidates)
        try:
            rdap = await rdap_domain(c["candidate_domain"])
            data["rdap"] = {k: v for k, v in rdap.items() if k != "raw"}
            reg = _parse_dt(rdap.get("registration_date"))
            if reg and (observed - reg).days <= 60:
                data["indicators"].append("recently_registered")
            if rdap.get("registrar"):
                data["indicators"].append(f"registrar:{rdap['registrar']}")
        except Exception:
            data["rdap"] = {"error": "RDAP unavailable for this candidate."}
        # Hosting geolocation (approximate, never treated as attacker location)
        try:
            geo = await ip_geolocation(ips[0])
            if geo:
                data["hosting"] = {"ip": ips[0], **geo}
                org_low = (geo.get("org") or "").lower()
                if any(org and (org in org_low or org_low in org) for org in company_orgs if len(org) > 4):
                    data["indicators"].append("same_hosting_organization")
        except Exception:
            pass
        if active:
            resp = None
            for scheme in ("https", "http"):
                try:
                    resp = await safe_request(f"{scheme}://{c['candidate_domain']}/", timeout=9, max_bytes=350_000)
                    break
                except (FetchError, UnsafeTargetError):
                    resp = None
                    continue
            data["active_checked"] = True
            if resp is not None:
                data["page_url"] = resp.final_url
                soup = BeautifulSoup(resp.content[:400_000], "html.parser")
                title = " ".join(soup.title.string.split()) if soup.title and soup.title.string else None
                data["title"] = title[:400] if title else None
                text = " ".join(resp.text[:250_000].split()).lower()
                login_hits = [t for t in LOGIN_TERMS if t in text[:120_000]]
                pay_hits = [t for t in PAYMENT_TERMS if t in text[:120_000]]
                has_password = bool(soup.find("input", {"type": "password"}))
                if has_password:
                    data["indicators"].append("password_form")
                if login_hits:
                    data["indicators"].append("login_language")
                if pay_hits:
                    data["indicators"].append("payment_language")
                brand_tokens = [t for t in (ctx.company_name.lower(), ctx.domain.split(".")[0].lower()) if len(t) >= 3]
                if title and any(tok in title.lower() for tok in brand_tokens):
                    data["indicators"].append("brand_name_in_title")
                if has_password or (login_hits and pay_hits):
                    data["state"] = "Corroborated" if (any(i in data["indicators"] for i in ("brand_name_in_title", "login_language", "password_form"))) else "Observed"
                data["screenshot_evidence"] = {
                    "kind": "html_snapshot",
                    "status_code": resp.status_code,
                    "final_url": resp.final_url,
                    "title": data["title"],
                    "body_sha256": hashlib.sha256(resp.content).hexdigest(),
                    "excerpt": resp.text[:4000],
                    "note": "HTML evidence snapshot. Automated screenshot capture is not enabled.",
                }
                try:
                    tls = await tls_metadata(c["candidate_domain"], resp.pinned_ip, 443, verify=True)
                    if tls.get("checked"):
                        data["certificate"] = {k: tls.get(k) for k in ("subject", "issuer", "serial_number", "san", "not_before", "not_after", "fingerprint_sha256", "valid", "error") if tls.get(k) is not None}
                except Exception:
                    pass
        # Confidence is an analytic score, not proof.
        conf = 0.25
        if c["similarity_score"] >= 0.8:
            conf += 0.15
        elif c["similarity_score"] >= 0.68:
            conf += 0.08
        if data["indicators"].count("recently_registered"):
            conf += 0.12
        if "password_form" in data["indicators"]:
            conf += 0.1
        if "brand_name_in_title" in data["indicators"]:
            conf += 0.1
        if "payment_language" in data["indicators"]:
            conf += 0.05
        if "same_ip_as_company" in data["indicators"]:
            conf -= 0.15
        data["confidence"] = round(max(0.05, min(0.9, conf)), 2) if data["state"] != "Corroborated" else round(max(0.55, min(0.9, conf + 0.25)), 2)
        return data

    resolved_pairs = sorted(resolved_pairs, key=lambda p: -p[0]["similarity_score"])[:12]
    enriched = list(await asyncio.gather(*(enrich(c, ips) for c, ips in resolved_pairs)))
    resolved_map = {c["candidate_domain"]: data for (c, _), data in zip(resolved_pairs, enriched)}

    stored = 0
    corroborated = 0
    flagged_findings = 0
    evidence_items: list[dict[str, Any]] = []
    for c in candidates:
        dom = c["candidate_domain"]
        info = resolved_map.get(dom, {"dns": {}, "rdap": {}, "certificate": {}, "hosting": {}, "title": None, "page_url": None, "screenshot_evidence": {}, "indicators": [c["technique"]], "state": "Candidate", "confidence": 0.3 if c["similarity_score"] >= 0.7 else 0.2, "active_checked": False})
        if dom not in resolved_map:
            info["dns"] = {"a": [], "aaaa": []}
        state = info["state"]
        existing = existing_map.get(dom)
        if existing is not None and existing.verified_by is not None and existing.state in ("Verified impersonation", "Rejected"):
            state = existing.state
        if state == "Corroborated":
            corroborated += 1
        await upsert(
            ctx.session,
            ImpersonationCandidate,
            {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "candidate_domain": dom,
                "punycode": c["punycode"],
                "similarity_score": float(c["similarity_score"]),
                "matched_brand": c["matched_brand"],
                "state": state,
                "confidence": float(info["confidence"]),
                "title": info.get("title"),
                "page_url": info.get("page_url"),
                "dns": info.get("dns") or {},
                "rdap": info.get("rdap") or {},
                "certificate": info.get("certificate") or {},
                "hosting": info.get("hosting") or {},
                "screenshot_evidence": {**info.get("screenshot_evidence", {}), "display_domain": c.get("display_domain"), "technique": c["technique"], "note": c.get("note")},
                "indicators": info.get("indicators") or [],
                "source": "DWI brand candidate engine + DNS/RDAP" + (" + controlled HTTP/TLS" if info.get("active_checked") else " (passive mode)"),
                "first_seen": observed,
                "last_seen": observed,
            },
            ["company_id", "candidate_domain"],
            ["investigation_id", "punycode", "similarity_score", "matched_brand", "confidence", "title", "page_url", "dns", "rdap", "certificate", "hosting", "screenshot_evidence", "indicators", "source", "last_seen", "state"],
        )
        stored += 1
        evidence_items.append({
            "candidate_domain": dom, "display_domain": c.get("display_domain"), "technique": c["technique"], "similarity_score": c["similarity_score"],
            "state": state, "confidence": info["confidence"], "indicators": info.get("indicators"), "title": info.get("title"), "page_url": info.get("page_url"),
            "dns": info.get("dns"), "rdap": {k: v for k, v in (info.get("rdap") or {}).items() if k in ("registrar", "registration_date", "expiration_date", "statuses")},
            "hosting": info.get("hosting"),
        })

        suspicious = state == "Corroborated" or ("same_ip_as_company" not in (info.get("indicators") or []) and c["technique"] in SUSPICIOUS_TECHNIQUES and (dom in resolved_map) and c["similarity_score"] >= 0.78)
        if state == "Corroborated":
            evidence = await save_evidence(
                ctx.session, tenant_id=ctx.tenant_id, company_id=ctx.company_id, investigation_id=ctx.investigation_id,
                kind="brand_candidate", content={"candidate": c, "enrichment": info}, source=info.get("page_url") or "DWI brand engine",
                discovery_method="multi-signal brand impersonation analysis", asset=dom,
            )
            flagged_findings += 1
            await add_finding(
                ctx,
                collector="brand_intelligence",
                category="brand",
                title=f"Corroborated impersonation candidate: {dom}",
                description=f"{c.get('display_domain')} scores {c['similarity_score']:.2f} similarity to {ctx.domain} and shows multiple corroborating signals ({', '.join(info.get('indicators') or [])}). The page is titled '{info.get('title') or 'untitled'}'. This is a corroborated candidate for analyst verification, not a confirmed fraud finding.",
                severity="high",
                confidence=float(info["confidence"]),
                risk_score=70,
                verification_state="Corroborated",
                asset=dom,
                source=info.get("page_url") or "DWI brand engine",
                discovery_method="multi-signal analysis (similarity, DNS, RDAP, HTTP content, TLS)",
                evidence_id=evidence.id,
                details={"similarity_score": c["similarity_score"], "technique": c["technique"], "indicators": info.get("indicators"), "title": info.get("title"), "hosting": info.get("hosting")},
            )
            await ctx.session.add(
                ThreatEvent(
                    tenant_id=ctx.tenant_id,
                    company_id=ctx.company_id,
                    event_type="brand_candidate_corroborated",
                    title=f"Corroborated brand impersonation candidate: {dom}",
                    description=f"Lookalike candidate for {ctx.domain} with signals: {', '.join(info.get('indicators') or [])}. Hosting location is approximate IP geolocation and not an attacker location.",
                    severity="high",
                    source="DWI brand intelligence",
                    occurred_at=observed,
                    latitude=(info.get("hosting") or {}).get("latitude"),
                    longitude=(info.get("hosting") or {}).get("longitude"),
                    country=(info.get("hosting") or {}).get("country"),
                    meta={"candidate_domain": dom, "similarity_score": c["similarity_score"], "indicators": info.get("indicators")},
                )
            )
        elif suspicious:
            flagged_findings += 1
            await add_finding(
                ctx,
                collector="brand_intelligence",
                category="brand",
                title=f"Lookalike domain resolves in DNS: {dom}",
                description=f"{dom} is a {c['technique'].replace('_', ' ')} variant of {ctx.domain} (similarity {c['similarity_score']:.2f}) and resolves to {', '.join((info.get('dns') or {}).get('a', []))}. Review the site before drawing conclusions.",
                severity="low" if not info.get("active_checked") else "medium",
                confidence=float(info["confidence"]),
                risk_score=30,
                verification_state="Observed",
                asset=dom,
                source="DWI brand candidate engine",
                discovery_method="candidate generation, DNS resolution and multi-signal scoring",
                details={"similarity_score": c["similarity_score"], "technique": c["technique"], "indicators": info.get("indicators"), "dns": info.get("dns"), "title": info.get("title")},
            )

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="brand_candidates",
        content={"primary_domain": ctx.domain, "scope_mode": ctx.scope_mode, "candidates": evidence_items},
        source="DWI brand candidate engine, DNS/RDAP/HTTP/TLS",
        discovery_method="algorithmic lookalike generation bounded to 60 candidates; no guarantee of completeness",
        asset=ctx.domain,
    )
    await add_finding(
        ctx,
        collector="brand_intelligence",
        category="brand",
        title=f"Brand intelligence evaluated {stored} lookalike candidates; {corroborated} corroborated",
        description=f"Generated {len(candidates)} candidate domains from character edits, homoglyphs, combosquats and TLD variations. {len(resolved_pairs)} resolved in DNS and received deeper checks. Similarity scores are indicators, not proof of fraud, and the candidate set is not exhaustive."
        + (" Page-level checks were skipped because active probing was not authorized." if not active else ""),
        severity="info",
        confidence=0.75,
        asset=ctx.domain,
        source="DWI brand candidate engine",
        discovery_method="deterministic lookalike candidate generation",
        evidence_id=evidence.id,
        details={"candidates": stored, "resolved": len(resolved_pairs), "corroborated": corroborated, "flagged": flagged_findings, "scope_mode": ctx.scope_mode, "active_checks": active},
    )
    add_timeline(ctx, "collector_completed", f"Brand intelligence evaluated {stored} candidates; {corroborated} corroborated.")
    return CollectorResult(
        records=stored,
        source_meta={"candidates": stored, "resolved": len(resolved_pairs), "corroborated": corroborated, "flagged": flagged_findings, "active_checks": active, "limit": 60},
    )
