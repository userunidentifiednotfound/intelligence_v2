from __future__ import annotations

import asyncio
from collections import Counter

from sqlalchemy.dialects.postgresql import insert as pg_insert

from ...models import DnsRecord, DomainAsset
from ..evidence import save_evidence
from ..network_intel import LookupError_, doh_query
from .base import CollectorContext, CollectorError, CollectorResult, add_finding, add_relationship, add_timeline, now, upsert

RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]


async def run(ctx: CollectorContext) -> CollectorResult:
    await upsert(
        ctx.session,
        DomainAsset,
        {
            "tenant_id": ctx.tenant_id,
            "company_id": ctx.company_id,
            "investigation_id": ctx.investigation_id,
            "domain": ctx.domain,
            "kind": "primary",
            "source": "dns",
            "first_seen": now(),
            "last_seen": now(),
            "meta": {"role": "primary domain"},
        },
        ["company_id", "domain"],
        ["kind", "source", "last_seen", "meta", "investigation_id"],
    )

    tasks = {rtype: asyncio.create_task(doh_query(ctx.domain, rtype)) for rtype in RECORD_TYPES}
    results: dict[str, dict] = {}
    errors: dict[str, str] = {}
    for rtype, task in tasks.items():
        try:
            results[rtype] = await task
        except LookupError_ as exc:
            errors[rtype] = str(exc)

    if not results:
        raise CollectorError("All DNS queries failed: " + "; ".join(sorted(set(errors.values()))))

    if all(res.get("status") == 3 for res in results.values()):
        raise CollectorError(f"Domain {ctx.domain} returned NXDOMAIN from the DNS resolver.")

    stored = 0
    counts: Counter[str] = Counter()
    observed = now()
    for rtype, res in results.items():
        for ans in res.get("answers", []):
            value = ans["data"][:4000]
            stmt = pg_insert(DnsRecord).values(
                tenant_id=ctx.tenant_id,
                company_id=ctx.company_id,
                investigation_id=ctx.investigation_id,
                domain=ctx.domain,
                record_type=ans["type"],
                value=value,
                ttl=ans.get("ttl"),
                resolver=res.get("resolver"),
                source=res.get("source", "DoH"),
                observed_at=observed,
            )
            stmt = stmt.on_conflict_do_update(
                index_elements=["company_id", "domain", "record_type", "value"],
                set_={
                    "ttl": stmt.excluded.ttl,
                    "resolver": stmt.excluded.resolver,
                    "source": stmt.excluded.source,
                    "observed_at": stmt.excluded.observed_at,
                    "investigation_id": stmt.excluded.investigation_id,
                },
            )
            await ctx.session.execute(stmt)
            stored += 1
            counts[ans["type"]] += 1
            target_label = None
            rel = None
            if ans["type"] in ("A", "AAAA"):
                rel, target_label = "resolves_to", ans["data"]
            elif ans["type"] == "NS":
                rel, target_label = "uses_nameserver", ans["data"].rstrip(".")
            elif ans["type"] == "MX":
                parts = ans["data"].split()
                target_label = parts[-1].rstrip(".") if parts else ans["data"]
                rel = "uses_mail_server"
            elif ans["type"] == "CNAME":
                rel, target_label = "aliases_to", ans["data"].rstrip(".")
            if rel and target_label:
                await add_relationship(
                    ctx,
                    source_type="domain",
                    source_id=ctx.domain,
                    source_label=ctx.domain,
                    target_type="ip" if ans["type"] in ("A", "AAAA") else "dns",
                    target_id=target_label,
                    target_label=target_label,
                    relationship=rel,
                    evidence={"record_type": ans["type"], "ttl": ans.get("ttl"), "resolver": res.get("resolver"), "source": res.get("source")},
                    confidence=0.95,
                )

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="dns_records",
        content={"domain": ctx.domain, "results": results, "errors": errors},
        source="DNS-over-HTTPS (dns.google / cloudflare-dns.com)",
        discovery_method="live DNS queries",
        asset=ctx.domain,
    )
    summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) or "no records"
    await add_finding(
        ctx,
        collector="dns",
        category="dns",
        title=f"DNS configuration collected for {ctx.domain}",
        description=f"Live DNS records observed: {summary}.",
        severity="info",
        confidence=0.95,
        asset=ctx.domain,
        source="DNS-over-HTTPS",
        discovery_method="A/AAAA/CNAME/MX/NS/TXT/SOA/CAA queries",
        evidence_id=evidence.id,
        details={"counts": dict(counts), "errors": errors},
    )
    if errors:
        add_timeline(ctx, "collector_partial", f"DNS collector completed with {len(errors)} failed record type(s).", {"errors": errors})
    add_timeline(ctx, "collector_completed", f"DNS collector stored {stored} records.")
    return CollectorResult(
        records=stored,
        partial=bool(errors),
        error=("Some DNS record types failed: " + ", ".join(sorted(errors))) if errors else None,
        source_meta={"sources": sorted({r.get("source", "DoH") for r in results.values()}), "errors": errors, "record_counts": dict(counts)},
    )
