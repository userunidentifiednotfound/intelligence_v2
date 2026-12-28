from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select

from ...models import CompanyDomain, DomainAsset
from ..evidence import save_evidence
from ..network_intel import LookupError_, rdap_domain
from .base import CollectorContext, CollectorError, CollectorResult, add_finding, add_timeline, now, upsert


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


async def run(ctx: CollectorContext) -> CollectorResult:
    try:
        data = await rdap_domain(ctx.domain)
    except LookupError_ as exc:
        raise CollectorError(str(exc)) from exc
    except Exception as exc:
        raise CollectorError(f"RDAP lookup failed: {exc.__class__.__name__}") from exc

    parsed = {k: v for k, v in data.items() if k != "raw"}
    protocol = data.get("protocol") or "rdap"
    is_whois = protocol == "whois"
    source_label = "WHOIS (port 43)" if is_whois else "RDAP"
    discovery_method = "WHOIS domain lookup" if is_whois else "RDAP registration lookup"
    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="whois_domain" if is_whois else "rdap_domain",
        content=data["raw"],
        source=data.get("source_url") or "rdap.org",
        discovery_method=discovery_method,
        asset=ctx.domain,
        meta={"redacted": data.get("registrant_redacted"), "protocol": protocol},
    )
    cd = (
        await ctx.session.execute(select(CompanyDomain).where(CompanyDomain.company_id == ctx.company_id, CompanyDomain.domain == ctx.domain))
    ).scalar_one_or_none()
    if cd:
        cd.rdap = parsed
        cd.last_seen = now()
    await upsert(
        ctx.session,
        DomainAsset,
        {
            "tenant_id": ctx.tenant_id,
            "company_id": ctx.company_id,
            "investigation_id": ctx.investigation_id,
            "domain": ctx.domain,
            "kind": "primary",
            "source": "rdap",
            "first_seen": now(),
            "last_seen": now(),
            "meta": {"registrar": data.get("registrar"), "registration_date": data.get("registration_date"), "expiration_date": data.get("expiration_date")},
        },
        ["company_id", "domain"],
        ["last_seen", "meta", "investigation_id"],
    )

    summary_parts = []
    if data.get("registrar"):
        summary_parts.append(f"Registrar: {data['registrar']}.")
    if data.get("registration_date"):
        summary_parts.append(f"Registered: {data['registration_date']}.")
    if data.get("expiration_date"):
        summary_parts.append(f"Expires: {data['expiration_date']}.")
    if data.get("registrant_redacted"):
        summary_parts.append(f"Registrant details are redacted in {'WHOIS' if is_whois else 'RDAP'}.")
    if not summary_parts:
        summary_parts.append(f"{source_label} returned limited registration data.")

    await add_finding(
        ctx,
        collector="rdap",
        category="registration",
        title="Domain registration record",
        description=" ".join(summary_parts),
        severity="info",
        confidence=0.95 if not is_whois else 0.85,
        asset=ctx.domain,
        source=source_label,
        discovery_method=discovery_method,
        evidence_id=evidence.id,
        details={
            "registrar": data.get("registrar"),
            "registrar_iana_id": data.get("registrar_iana_id"),
            "registration_date": data.get("registration_date"),
            "expiration_date": data.get("expiration_date"),
            "last_changed": data.get("last_changed"),
            "nameservers": data.get("nameservers"),
            "statuses": data.get("statuses"),
            "registrant_redacted": data.get("registrant_redacted"),
            "dnssec": bool((data.get("secure_dns") or {}).get("delegationSigned")),
        },
    )

    expires = _parse(data.get("expiration_date"))
    if expires:
        days = (expires - datetime.now(timezone.utc)).days
        if days < 0:
            await add_finding(
                ctx,
                collector="rdap",
                category="registration",
                title="Domain registration record shows an expired date",
                description=f"The registry RDAP record lists an expiration date {abs(days)} day(s) in the past. Verify the current registration status with the registrar.",
                severity="high",
                confidence=0.7,
                risk_score=60,
                verification_state="Observed",
                asset=ctx.domain,
                source=source_label,
                discovery_method="expiration event check",
                evidence_id=evidence.id,
                details={"expiration_date": data.get("expiration_date"), "days_remaining": days},
            )
        elif days <= 30:
            await add_finding(
                ctx,
                collector="rdap",
                category="registration",
                title="Domain registration expires within 30 days",
                description=f"The registry expiration date is {days} day(s) away. Confirm that renewal is in place.",
                severity="medium" if days > 7 else "high",
                confidence=0.85,
                risk_score=40 if days > 7 else 65,
                asset=ctx.domain,
                source=source_label,
                discovery_method="expiration event check",
                evidence_id=evidence.id,
                details={"expiration_date": data.get("expiration_date"), "days_remaining": days},
            )

    add_timeline(ctx, "collector_completed", f"{source_label} registration lookup completed.")
    return CollectorResult(
        records=1,
        source_meta={
            "source_url": data.get("source_url"),
            "registrar": data.get("registrar"),
            "redacted": data.get("registrant_redacted"),
            "protocol": protocol,
        },
    )
