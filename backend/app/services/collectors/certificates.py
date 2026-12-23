from __future__ import annotations

import asyncio
import base64
import hashlib
import re
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ...models import Certificate
from ..domain import is_subdomain_of
from ..evidence import save_evidence
from ..http_safe import USER_AGENT, cert_to_pem_fields
from .base import CollectorContext, CollectorError, CollectorResult, add_finding, add_relationship, add_timeline, now

NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def _clean_name(name: str) -> str | None:
    n = name.strip().lower().rstrip(".")
    if n.startswith("*."):
        n = n[2:]
    if not n or len(n) > 253 or not NAME_RE.match(n):
        return None
    try:
        return n.encode("idna").decode("ascii")
    except UnicodeError:
        return None


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def _fetch_certspotter(domain: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    certs: list[dict[str, Any]] = []
    raw_pages: list[Any] = []
    meta: dict[str, Any] = {"source": "CertSpotter", "truncated": False}
    after: str | None = None
    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
        for page in range(3):
            params: dict[str, Any] = {"domain": domain, "include_subdomains": "true", "expand": "cert"}
            if after:
                params["after"] = after
            r = await client.get("https://api.certspotter.com/v1/issuances", params=params)
            if r.status_code == 429:
                raise CollectorError("CertSpotter rate limit reached (HTTP 429).")
            if r.status_code != 200:
                raise CollectorError(f"CertSpotter returned HTTP {r.status_code}.")
            data = r.json()
            if not isinstance(data, list):
                raise CollectorError("CertSpotter returned an unexpected response.")
            raw_pages.append(data)
            for item in data:
                cert_wrap = item.get("cert") or {}
                b64 = cert_wrap.get("data") if isinstance(cert_wrap, dict) else None
                if not b64:
                    continue
                try:
                    der = base64.b64decode(b64)
                    fields = cert_to_pem_fields(der)
                except Exception:
                    continue
                fp = fields["fingerprint_sha256"]
                names: list[str] = []
                for raw_name in (fields.get("san") or []) + [item.get("common_name")]:
                    cn = _clean_name(str(raw_name)) if raw_name else None
                    if cn and cn not in names:
                        names.append(cn)
                certs.append(
                    {
                        "dedupe_key": fp or cert_wrap.get("sha256") or hashlib.sha256(b64.encode()).hexdigest(),
                        "subject": fields["subject"],
                        "issuer": fields["issuer"],
                        "serial_number": fields["serial_number"],
                        "san": names,
                        "fingerprint_sha256": fp,
                        "not_before": fields["not_before"],
                        "not_after": fields["not_after"],
                        "revoked": bool(item.get("revoked")),
                        "source_url": "https://api.certspotter.com/v1/issuances",
                    }
                )
            if len(data) < 100:
                break
            last_id = data[-1].get("id")
            if not last_id:
                break
            after = str(last_id)
            if page == 2:
                meta["truncated"] = True
    return certs, {**meta, "pages": len(raw_pages), "raw_pages": raw_pages}


async def _fetch_crtsh(domain: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    certs: list[dict[str, Any]] = []
    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
        r = await client.get("https://crt.sh/", params={"q": domain, "output": "json"})
        if r.status_code == 429:
            raise CollectorError("crt.sh rate limit reached (HTTP 429).")
        if r.status_code != 200:
            raise CollectorError(f"crt.sh returned HTTP {r.status_code}.")
        try:
            rows = r.json()
        except ValueError as exc:
            raise CollectorError("crt.sh returned non-JSON content.") from exc
    if not isinstance(rows, list):
        raise CollectorError("crt.sh returned an unexpected response.")
    seen: set[str] = set()
    for row in rows[:300]:
        names: list[str] = []
        for raw_name in str(row.get("name_value", "")).splitlines() + [str(row.get("common_name", ""))]:
            cn = _clean_name(raw_name)
            if cn and cn not in names:
                names.append(cn)
        if not names:
            continue
        issuer = str(row.get("issuer_name", ""))[:300]
        serial = str(row.get("serial_number", "") or "")
        not_before = _parse_iso(row.get("not_before") or row.get("entry_timestamp"))
        not_after = _parse_iso(row.get("not_after"))
        key_src = serial or f"{row.get('issuer_ca_id')}|{row.get('common_name')}|{row.get('not_before')}|{row.get('not_after')}"
        key = hashlib.sha256(key_src.encode()).hexdigest()
        if key in seen:
            continue
        seen.add(key)
        certs.append(
            {
                "dedupe_key": f"crt:{key[:40]}",
                "subject": f"CN={row.get('common_name')}" if row.get("common_name") else ", ".join(names[:2]),
                "issuer": issuer or None,
                "serial_number": serial or None,
                "san": names,
                "fingerprint_sha256": None,
                "not_before": not_before,
                "not_after": not_after,
                "revoked": False,
                "source_url": "https://crt.sh/",
            }
        )
    return certs, {"source": "crt.sh", "rows": len(rows), "truncated": len(rows) > 300, "raw": rows[:100]}


async def run(ctx: CollectorContext) -> CollectorResult:
    sources_used: list[str] = []
    errors: list[str] = []
    collected: list[dict[str, Any]] = []
    raw_evidence: dict[str, Any] = {}

    try:
        cs_certs, cs_meta = await _fetch_certspotter(ctx.domain)
        collected.extend(cs_certs)
        sources_used.append("CertSpotter CT API")
        raw_evidence["certspotter"] = cs_meta
    except (CollectorError, httpx.HTTPError, asyncio.TimeoutError) as exc:
        errors.append(f"CertSpotter: {exc}")

    # Use crt.sh as a secondary source when CertSpotter fails or returns nothing.
    if not collected:
        try:
            crt_certs, crt_meta = await _fetch_crtsh(ctx.domain)
            collected.extend(crt_certs)
            sources_used.append("crt.sh")
            raw_evidence["crtsh"] = crt_meta
        except (CollectorError, httpx.HTTPError, asyncio.TimeoutError) as exc:
            errors.append(f"crt.sh: {exc}")

    if not collected and errors:
        raise CollectorError("Certificate Transparency lookup failed. " + " | ".join(errors))

    # Deduplicate within this run, keeping entries with fingerprints when duplicates collide.
    by_key: dict[str, dict[str, Any]] = {}
    for c in collected:
        key = c["dedupe_key"]
        if key not in by_key or (not by_key[key].get("fingerprint_sha256") and c.get("fingerprint_sha256")):
            by_key[key] = c
    unique = list(by_key.values())[:500]

    observed = now()
    names_seen: set[str] = set()
    valid = 0
    for c in unique:
        not_after = c.get("not_after")
        if c.get("revoked"):
            status = "revoked"
        elif not_after and not_after < observed:
            status = "expired"
        else:
            status = "valid"
            valid += 1
        stmt = pg_insert(Certificate).values(
            tenant_id=ctx.tenant_id,
            company_id=ctx.company_id,
            investigation_id=ctx.investigation_id,
            dedupe_key=c["dedupe_key"][:300],
            subject=(c.get("subject") or "")[:500] or None,
            issuer=(c.get("issuer") or "")[:300] or None,
            serial_number=(c.get("serial_number") or "")[:160] or None,
            san=c.get("san") or [],
            fingerprint_sha256=c.get("fingerprint_sha256"),
            not_before=c.get("not_before"),
            not_after=not_after,
            status=status,
            source="CertSpotter" if "CertSpotter CT API" in sources_used else "crt.sh",
            source_url=c.get("source_url"),
            first_seen=observed,
            observed_at=observed,
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=["company_id", "dedupe_key"],
            set_={
                "status": stmt.excluded.status,
                "observed_at": stmt.excluded.observed_at,
                "investigation_id": stmt.excluded.investigation_id,
                "san": stmt.excluded.san,
            },
        )
        await ctx.session.execute(stmt)
        for name in c.get("san") or []:
            if is_subdomain_of(name, ctx.domain):
                names_seen.add(name)
                cert_label = f"cert:{c['dedupe_key'][:16]}"
                await add_relationship(
                    ctx,
                    source_type="certificate",
                    source_id=cert_label,
                    source_label=cert_label,
                    target_type="domain" if name == ctx.domain else "subdomain",
                    target_id=name,
                    target_label=name,
                    relationship="certificate_covers",
                    evidence={"source": "Certificate Transparency", "issuer": c.get("issuer"), "not_after": c.get("not_after").isoformat() if c.get("not_after") else None, "fingerprint_sha256": c.get("fingerprint_sha256")},
                    confidence=0.95,
                )

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="certificate_transparency",
        content=raw_evidence,
        source=", ".join(sources_used) or "Certificate Transparency",
        discovery_method="CT log search",
        asset=ctx.domain,
    )
    findings_added = 0
    await add_finding(
        ctx,
        collector="certificates",
        category="certificates",
        title=f"{len(unique)} certificate record(s) found in Certificate Transparency",
        description=f"{len(names_seen)} unique hostname(s) within {ctx.domain} appear in certificate SANs. {valid} certificate(s) are currently within their validity period.",
        severity="info",
        confidence=0.9,
        asset=ctx.domain,
        source=", ".join(sources_used),
        discovery_method="Certificate Transparency search",
        evidence_id=evidence.id,
        details={"certificates": len(unique), "unique_hostnames": len(names_seen), "currently_valid": valid, "errors": errors},
    )
    findings_added += 1

    # Expiring certificates (not yet expired) are actionable.
    for c in unique:
        na = c.get("not_after")
        if not na or c.get("revoked") or na < observed:
            continue
        days = (na - observed).days
        if days <= 30:
            hosts = [n for n in c.get("san") or [] if is_subdomain_of(n, ctx.domain)]
            await add_finding(
                ctx,
                collector="certificates",
                category="certificates",
                title=f"Certificate expires in {days} day(s)",
                description=f"A certificate covering {', '.join(hosts[:5]) or ctx.domain} expires on {na.isoformat()} (issuer: {c.get('issuer') or 'unknown'}).",
                severity="high" if days <= 7 else "medium",
                confidence=0.85,
                risk_score=60 if days <= 7 else 35,
                verification_state="Observed",
                asset=hosts[0] if hosts else ctx.domain,
                source=", ".join(sources_used),
                discovery_method="CT expiry check",
                evidence_id=evidence.id,
                details={"not_after": na.isoformat(), "days_remaining": days, "issuer": c.get("issuer"), "fingerprint_sha256": c.get("fingerprint_sha256")},
            )
            findings_added += 1

    add_timeline(ctx, "collector_completed", f"Certificate collector stored {len(unique)} certificate record(s).")
    return CollectorResult(
        records=len(unique),
        partial=bool(errors and unique),
        error=("Some CT sources failed: " + " | ".join(errors)) if errors and unique else None,
        source_meta={"sources": sources_used, "errors": errors, "certificates": len(unique), "unique_hostnames": len(names_seen)},
    )
