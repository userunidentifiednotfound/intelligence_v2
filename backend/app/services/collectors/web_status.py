from __future__ import annotations

import asyncio
from typing import Any

from bs4 import BeautifulSoup
from sqlalchemy import select

from ...models import Subdomain, WebService
from ..evidence import save_evidence
from ..http_safe import FetchError, SafeResponse, UnsafeTargetError, safe_request, tls_metadata
from .base import CollectorContext, CollectorError, CollectorResult, add_finding, add_timeline, now, require_active, upsert

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", "low"),
    ("content-security-policy", "Content Security Policy", "low"),
    ("x-frame-options", "X-Frame-Options", "low"),
    ("x-content-type-options", "X-Content-Type-Options", "low"),
    ("referrer-policy", "Referrer-Policy", "low"),
]

MAX_WEB_HOSTS = 300
PROBE_TIMEOUT_SECONDS = 8.0
PROBE_CONCURRENCY = 16


def _title(resp: SafeResponse) -> str | None:
    try:
        ctype = resp.headers.get("content-type", "")
        if "html" not in ctype.lower() and not resp.content.lstrip()[:15].lower().startswith((b"<!doctype", b"<html")):
            return None
        soup = BeautifulSoup(resp.content[:200_000], "html.parser")
        if soup.title and soup.title.string:
            return " ".join(soup.title.string.split())[:400]
    except Exception:
        return None
    return None


async def _probe(host: str, scheme: str) -> tuple[SafeResponse | None, str | None]:
    try:
        return await safe_request(f"{scheme}://{host}/", timeout=PROBE_TIMEOUT_SECONDS, max_bytes=400_000), None
    except (FetchError, UnsafeTargetError) as exc:
        return None, f"{exc.__class__.__name__}: {exc}"[:220]
    except Exception as exc:
        return None, f"{exc.__class__.__name__}"[:220]


async def run(ctx: CollectorContext) -> CollectorResult:
    require_active(ctx, "Web status and security-header analysis")

    hosts: list[str] = [ctx.domain]
    subs = (await ctx.session.execute(select(Subdomain).where(Subdomain.company_id == ctx.company_id))).scalars().all()
    sub_by_host = {s.subdomain: s for s in subs}
    for sub in sorted(subs, key=lambda s: s.subdomain):
        if sub.resolution_status == "resolved" and sub.subdomain != ctx.domain:
            hosts.append(sub.subdomain)
    # Probe every resolved subdomain web application, up to the safety cap.
    hosts = hosts[:MAX_WEB_HOSTS]
    sem = asyncio.Semaphore(PROBE_CONCURRENCY)
    errors: list[str] = []
    observed = now()
    saved_rows = 0
    https_ok_hosts = 0
    http_only_hosts = 0
    good_hosts = 0
    findings = 0
    results: list[dict[str, Any]] = []

    async def probe_host(host: str) -> dict[str, Any]:
        """Network probes only. Database writes happen sequentially afterwards."""
        async with sem:
            https_resp, https_err = await _probe(host, "https")
            http_resp, http_err = await _probe(host, "http")
            tls: dict[str, Any] = {"checked": False}
            if https_resp is not None or https_err:
                ip = https_resp.pinned_ip if https_resp else None
                tls = await tls_metadata(host, ip, 443, verify=True)
                if "error" in tls:
                    unverified = await tls_metadata(host, ip, 443, verify=False)
                    unverified["verified"] = False
                    unverified["verification_error"] = tls.get("error")
                    unverified["valid"] = False
                    tls = unverified
            return {
                "host": host, "https_resp": https_resp, "http_resp": http_resp,
                "https_err": https_err, "http_err": http_err, "tls": tls,
            }

    probed = await asyncio.gather(*(probe_host(h) for h in hosts))

    for item in probed:
        host = item["host"]
        https_resp: SafeResponse | None = item["https_resp"]
        http_resp: SafeResponse | None = item["http_resp"]
        https_err: str | None = item["https_err"]
        http_err: str | None = item["http_err"]
        tls: dict[str, Any] = item["tls"]
        evidence_id = None
        if https_resp or http_resp:
            snapshot = {
                "hostname": host,
                "https": {
                    "status": https_resp.status_code if https_resp else None,
                    "error": https_err,
                    "headers": https_resp.headers if https_resp else None,
                    "title": _title(https_resp) if https_resp else None,
                    "final_url": https_resp.final_url if https_resp else None,
                    "redirect_chain": https_resp.redirect_chain if https_resp else [],
                    "body_sha256": __import__("hashlib").sha256(https_resp.content).hexdigest() if https_resp else None,
                    "body_excerpt": https_resp.text[:60000] if https_resp else None,
                },
                "http": {
                    "status": http_resp.status_code if http_resp else None,
                    "error": http_err,
                    "headers": http_resp.headers if http_resp else None,
                    "title": _title(http_resp) if http_resp else None,
                    "final_url": http_resp.final_url if http_resp else None,
                    "redirect_chain": http_resp.redirect_chain if http_resp else [],
                    "body_sha256": __import__("hashlib").sha256(http_resp.content).hexdigest() if http_resp else None,
                    "body_excerpt": http_resp.text[:60000] if http_resp else None,
                },
                "tls": tls,
                "observed_at": observed.isoformat(),
            }
            ev = await save_evidence(
                ctx.session,
                tenant_id=ctx.tenant_id,
                company_id=ctx.company_id,
                investigation_id=ctx.investigation_id,
                kind="web_snapshot",
                content=snapshot,
                source=f"https://{host}/ and http://{host}/",
                discovery_method="pinned HTTP GET, no exploitation",
                asset=host,
            )
            evidence_id = ev.id

        host_best: dict[str, Any] = {}
        for scheme, resp, err in (("https", https_resp, https_err), ("http", http_resp, http_err)):
            if resp is None:
                if err:
                    errors.append(f"{scheme}://{host}: {err}")
                continue
            title = _title(resp)
            content = {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "hostname": host,
                "scheme": scheme,
                "url": f"{scheme}://{host}/",
                "final_url": resp.final_url,
                "status_code": resp.status_code,
                "redirect_chain": resp.redirect_chain,
                "title": title,
                "server": resp.headers.get("server"),
                "tls": tls if scheme == "https" else {},
                "security_headers": {name: resp.headers.get(name) for name, _, _ in SECURITY_HEADERS},
                "headers": {k: v[:1000] for k, v in list(resp.headers.items())[:80]},
                "ip_address": resp.pinned_ip,
                "evidence_id": evidence_id,
                "observed_at": observed,
            }
            await upsert(ctx.session, WebService, content, ["company_id", "scheme", "hostname"])
            saved_rows += 1
            host_best[scheme] = resp
        if not host_best:
            results.append({"host": host, "responded": False})
            continue

        good_hosts += 1
        best = host_best.get("https") or host_best.get("http")
        if "https" in host_best:
            https_ok_hosts += 1
        else:
            http_only_hosts += 1
            findings += 1
            await add_finding(
                ctx,
                collector="web_status",
                category="web_security",
                title=f"HTTPS is not available for {host}",
                description=f"{host} responded over plain HTTP (status {host_best['http'].status_code}) but an HTTPS connection could not be established. Traffic to this host may be exposed in transit.",
                severity="medium",
                confidence=0.85,
                risk_score=45,
                verification_state="Observed",
                asset=host,
                source=f"https://{host}/",
                discovery_method="pinned TLS and HTTP probe",
                evidence_id=evidence_id,
                details={"http_status": host_best["http"].status_code, "https_error": https_err},
            )

        # Security headers are evaluated on the preferred scheme.
        for header, label, sev in SECURITY_HEADERS:
            if header == "strict-transport-security" and "https" not in host_best:
                continue
            if not best.headers.get(header):
                findings += 1
                await add_finding(
                    ctx,
                    collector="web_status",
                    category="web_security",
                    title=f"Missing {label} header on {host}",
                    description=f"The response from {best.final_url} does not include the {header} header. This is a hardening gap, not evidence of compromise.",
                    severity=sev,
                    confidence=0.9,
                    risk_score=10,
                    verification_state="Observed",
                    asset=host,
                    source=best.final_url,
                    discovery_method="HTTP response header check",
                    evidence_id=evidence_id,
                    details={"header": header, "final_url": best.final_url, "status_code": best.status_code, "remediation": f"Configure the {header} response header."},
                )

        # Certificate checks.
        if "https" in host_best:
            cert = tls
            if cert.get("expired"):
                findings += 1
                await add_finding(
                    ctx,
                    collector="web_status",
                    category="tls",
                    title=f"TLS certificate has expired on {host}",
                    description=f"The certificate presented by {host} expired on {cert.get('not_after')}.",
                    severity="high",
                    confidence=0.9,
                    risk_score=65,
                    verification_state="Observed",
                    asset=host,
                    source=f"TLS handshake to {host}:443",
                    discovery_method="pinned TLS inspection",
                    evidence_id=evidence_id,
                    details={"not_after": cert.get("not_after"), "issuer": cert.get("issuer"), "fingerprint_sha256": cert.get("fingerprint_sha256")},
                )
            elif cert.get("not_after"):
                from datetime import datetime, timezone

                try:
                    na = datetime.fromisoformat(cert["not_after"])
                    days = (na - datetime.now(timezone.utc)).days
                    if 0 <= days <= 30:
                        findings += 1
                        await add_finding(
                            ctx,
                            collector="web_status",
                            category="tls",
                            title=f"TLS certificate expires in {days} day(s) on {host}",
                            description=f"The certificate presented by {host} expires on {cert.get('not_after')}.",
                            severity="high" if days <= 7 else "medium",
                            confidence=0.9,
                            risk_score=60 if days <= 7 else 35,
                            verification_state="Observed",
                            asset=host,
                            source=f"TLS handshake to {host}:443",
                            discovery_method="pinned TLS inspection",
                            evidence_id=evidence_id,
                            details={"not_after": cert.get("not_after"), "days_remaining": days, "issuer": cert.get("issuer")},
                        )
                except ValueError:
                    pass
            if cert.get("verification_error"):
                findings += 1
                await add_finding(
                    ctx,
                    collector="web_status",
                    category="tls",
                    title=f"TLS certificate verification failed on {host}",
                    description=f"A verified TLS connection to {host} failed: {cert.get('verification_error')}. The certificate was inspected without verification for metadata only.",
                    severity="medium",
                    confidence=0.85,
                    risk_score=45,
                    verification_state="Observed",
                    asset=host,
                    source=f"TLS handshake to {host}:443",
                    discovery_method="pinned TLS inspection",
                    evidence_id=evidence_id,
                    details={"verification_error": cert.get("verification_error"), "issuer": cert.get("issuer"), "subject": cert.get("subject"), "not_after": cert.get("not_after")},
                )
        if sub_by_host.get(host) is not None:
            sub_by_host[host].http_status = best.status_code
        results.append({"host": host, "responded": True, "https": "https" in host_best, "http": "http" in host_best, "status": best.status_code})

    responded = [r for r in results if r.get("responded")]
    await add_finding(
        ctx,
        collector="web_status",
        category="web_surface",
        title=f"Web surface: {len(responded)} of {len(hosts)} host(s) responded",
        description=f"{https_ok_hosts} host(s) answered over HTTPS and {http_only_hosts} answered over HTTP only. {len(errors)} probe error(s) occurred."
        + (" Some probes failed; see collector details." if errors else ""),
        severity="info",
        confidence=0.9,
        asset=ctx.domain,
        source="controlled HTTP/TLS probes",
        discovery_method="pinned HTTP GET and TLS inspection",
        details={"hosts_probed": len(hosts), "responded": len(responded), "https": https_ok_hosts, "http_only": http_only_hosts, "errors": errors[:30], "results": results},
    )
    if not responded and errors:
        raise CollectorError("Web probes failed for all hosts: " + "; ".join(errors[:3]))
    add_timeline(ctx, "collector_completed", f"Web status collector probed {len(hosts)} host(s); {len(responded)} responded.")
    return CollectorResult(
        records=saved_rows,
        partial=bool(errors and responded),
        error=("Some probes failed: " + "; ".join(errors[:3])) if errors and responded else None,
        source_meta={"hosts_probed": len(hosts), "responded": len(responded), "https_hosts": https_ok_hosts, "http_only": http_only_hosts, "errors": errors[:30], "hosts": hosts},
    )
