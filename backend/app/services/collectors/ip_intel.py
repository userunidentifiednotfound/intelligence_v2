from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy import select

from ...models import DnsRecord, IpAddress, Subdomain
from ..evidence import save_evidence
from ..network_intel import LookupError_, ip_geolocation, rdap_ip, resolve_ips, reverse_dns
from .base import CollectorContext, CollectorError, CollectorResult, add_finding, add_timeline, now, upsert

SHARED_INFRA_HINTS = (
    "amazon", "aws", "cloudflare", "google", "microsoft", "azure", "akamai", "fastly", "digitalocean",
    "hetzner", "ovh", "oracle", "alibaba", "tencent", "linode", "vultr", "leaseweb", "rackspace",
    "netlify", "vercel", "github", "incapsula", "imperva", "sucuri", "stackpath", "choopa",
)


def _is_shared(org: str | None, isp: str | None) -> bool | None:
    text = f"{org or ''} {isp or ''}".lower()
    if any(hint in text for hint in SHARED_INFRA_HINTS):
        return True
    return None


async def run(ctx: CollectorContext) -> CollectorResult:
    host_ips: dict[str, list[str]] = {}

    # Apex from stored DNS records, with a live fallback.
    dns_rows = (
        await ctx.session.execute(
            select(DnsRecord).where(
                DnsRecord.company_id == ctx.company_id,
                DnsRecord.domain == ctx.domain,
                DnsRecord.record_type.in_(["A", "AAAA"]),
            )
        )
    ).scalars().all()
    apex_ips = [r.value for r in dns_rows]
    if not apex_ips:
        try:
            apex_ips = await resolve_ips(ctx.domain)
        except Exception:
            apex_ips = []
    if apex_ips:
        host_ips[ctx.domain] = sorted(set(apex_ips))

    # Subdomains with resolved addresses.
    subs = (await ctx.session.execute(select(Subdomain).where(Subdomain.company_id == ctx.company_id))).scalars().all()
    for sub in subs:
        if sub.ip_addresses:
            host_ips[sub.subdomain] = [str(ip) for ip in sub.ip_addresses]
        elif sub.resolution_status == "candidate":
            try:
                ips = await resolve_ips(sub.subdomain)
            except Exception:
                ips = []
            if ips:
                host_ips[sub.subdomain] = ips
                sub.ip_addresses = ips
                sub.resolution_status = "resolved"
                sub.verification_state = "Observed"

    unique_ips = sorted({ip for ips in host_ips.values() for ip in ips})
    if not unique_ips:
        raise CollectorError("No IP addresses were resolved for the primary domain or discovered subdomains.")

    truncated = len(unique_ips) > 40
    targets = unique_ips[:40]
    sem = asyncio.Semaphore(6)
    lookup_errors: list[str] = []

    async def enrich(ip: str) -> dict[str, Any]:
        async with sem:
            rdap_task = asyncio.create_task(rdap_ip(ip))
            geo_task = asyncio.create_task(ip_geolocation(ip))
            ptr_task = asyncio.create_task(reverse_dns(ip))
            try:
                rdap = await rdap_task
            except (LookupError_, Exception) as exc:  # noqa: B014
                rdap = {"error": str(exc)[:200]}
            try:
                geo = await geo_task
            except Exception as exc:
                geo = {"error": exc.__class__.__name__}
            try:
                ptr = await ptr_task
            except Exception:
                ptr = None
            return {"ip": ip, "rdap": rdap, "geo": geo, "ptr": ptr}

    results = await asyncio.gather(*(enrich(ip) for ip in targets))
    hosts_by_ip: dict[str, list[str]] = {}
    for host, ips in host_ips.items():
        for ip in ips:
            hosts_by_ip.setdefault(ip, []).append(host)

    observed = now()
    stored = 0
    rdap_ok = 0
    for res in results:
        ip = res["ip"]
        rdap = res["rdap"]
        geo = res["geo"]
        sources: list[str] = ["dns"]
        if "error" not in rdap:
            rdap_ok += 1
            sources.append(f"rdap:{rdap.get('handle') or 'registry'}")
        else:
            lookup_errors.append(f"RDAP {ip}: {rdap.get('error')}")
        geo_ok = bool(geo and "error" not in geo and (geo.get("country") or geo.get("org")))
        if geo_ok:
            sources.append(geo.get("source", "geolocation"))
        org_name = (rdap.get("org") if "error" not in rdap else None) or (geo.get("org") if geo_ok else None)
        isp = geo.get("isp") if geo_ok else None
        ptr = res.get("ptr")
        if ptr:
            sources.append("doh:ptr")
        await upsert(
            ctx.session,
            IpAddress,
            {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "ip": ip,
                "version": 6 if ":" in ip else 4,
                "asn": (rdap.get("asn") if "error" not in rdap else None) or (geo.get("asn") if geo_ok else None),
                "network_prefix": rdap.get("network_prefix") if "error" not in rdap else None,
                "org_name": org_name,
                "isp": isp,
                "reverse_dns": ptr,
                "country": (geo.get("country") if geo_ok else None) or (rdap.get("country") if "error" not in rdap else None),
                "city": geo.get("city") if geo_ok else None,
                "latitude": geo.get("latitude") if geo_ok else None,
                "longitude": geo.get("longitude") if geo_ok else None,
                "shared_infrastructure": _is_shared(org_name, isp),
                "sources": sources,
                "observed_at": observed,
            },
            ["company_id", "ip"],
            ["investigation_id", "asn", "network_prefix", "org_name", "isp", "reverse_dns", "country", "city", "latitude", "longitude", "shared_infrastructure", "sources", "observed_at"],
        )
        stored += 1

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="ip_intelligence",
        content={"hosts": host_ips, "results": results, "truncated": truncated, "errors": lookup_errors},
        source="RDAP, ipwho.is/ipapi.co, DNS PTR",
        discovery_method="pinned IP enrichment",
        asset=ctx.domain,
    )
    shared_count = sum(1 for r in results if _is_shared((r["rdap"].get("org") if "error" not in r["rdap"] else None) or (r["geo"].get("org") if r.get("geo") else None), r["geo"].get("isp") if r.get("geo") else None))
    await add_finding(
        ctx,
        collector="ip_intelligence",
        category="infrastructure",
        title=f"{len(unique_ips)} unique IP address(es) host {len(host_ips)} hostname(s)",
        description=f"ASN and network ownership were enriched for {rdap_ok} of {stored} IP address(es)."
        + (f" {shared_count} address(es) belong to shared or cloud infrastructure, so they are not treated as company-exclusive." if shared_count else "")
        + (f" {len(unique_ips) - len(targets)} additional IP(s) were not enriched because of the {len(targets)}-IP bound." if truncated else ""),
        severity="info",
        confidence=0.85,
        asset=ctx.domain,
        source="RDAP, geolocation, DNS PTR",
        discovery_method="IP enrichment",
        evidence_id=evidence.id,
        details={"unique_ips": len(unique_ips), "enriched": stored, "shared_infrastructure": shared_count, "truncated": truncated, "lookup_errors": len(lookup_errors)},
    )
    add_timeline(ctx, "collector_completed", f"IP intelligence stored {stored} IP address record(s).")
    partial = bool(lookup_errors) and rdap_ok == 0
    return CollectorResult(
        records=stored,
        partial=partial,
        error=("RDAP enrichment failed for all addresses; geolocation and DNS data were kept." if partial else None),
        source_meta={"unique_ips": len(unique_ips), "enriched": stored, "rdap_ok": rdap_ok, "truncated": truncated, "lookup_errors": lookup_errors[:10]},
    )
