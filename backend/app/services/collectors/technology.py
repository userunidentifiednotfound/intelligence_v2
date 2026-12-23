from __future__ import annotations

import hashlib
import re
from typing import Any

from bs4 import BeautifulSoup
from sqlalchemy import select

from ...models import Technology, WebService
from ..evidence import read_artifact, save_evidence
from .base import CollectorContext, CollectorError, CollectorResult, add_finding, add_timeline, now, require_active, upsert

CPE_VENDORS: dict[str, tuple[str, str, str]] = {
    # key: (vendor, product, category)
    "nginx": ("f5", "nginx", "web_server"),
    "apache_http_server": ("apache", "http_server", "web_server"),
    "apache_tomcat": ("apache", "tomcat", "application_server"),
    "microsoft_iis": ("microsoft", "internet_information_services", "web_server"),
    "openssl": ("openssl", "openssl", "cryptography"),
    "php": ("php", "php", "programming_language"),
    "wordpress": ("wordpress", "wordpress", "cms"),
    "drupal": ("drupal", "drupal", "cms"),
    "joomla": ("joomla", "joomla\\!", "cms"),
    "jquery": ("jquery", "jquery", "javascript_library"),
    "bootstrap": ("getbootstrap", "bootstrap", "ui_framework"),
}

VERSION_RE = re.compile(r"(\d+(?:\.\d+){0,3})")


def _mk(name: str, category: str, evidence: str, confidence: float, vendor: str | None = None, version: str | None = None, cpe_key: str | None = None) -> dict[str, Any]:
    cpe = None
    base_name = name.lower().replace(" ", "_").replace("!", "").replace(".", "")
    if cpe_key and cpe_key in CPE_VENDORS and version:
        v, p, _ = CPE_VENDORS[cpe_key]
        cpe = f"cpe:2.3:a:{v}:{p}:{version}:*:*:*:*:*:*:*"
    return {
        "name": name,
        "vendor": vendor,
        "version": version,
        "category": category,
        "cpe": cpe,
        "cpe_key": cpe_key,
        "confidence": confidence,
        "evidence": {"detail": evidence[:300]},
        "key": base_name,
    }


def _extract_version(text: str) -> str | None:
    m = VERSION_RE.search(text)
    return m.group(1)[:40] if m else None


def detect_technologies(headers: dict[str, str], html: str, set_cookies: list[str] | None = None) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    cookies = " ".join(set_cookies or []) + " " + headers.get("set-cookie", "")
    soup = BeautifulSoup(html[:600_000], "html.parser")
    generator = ""
    for meta in soup.find_all("meta"):
        if (meta.get("name") or "").lower() == "generator":
            generator = (meta.get("content") or "").strip()
    generator_low = generator.lower()

    def add(t: dict[str, Any]) -> None:
        key = t["key"]
        existing = found.get(key)
        if existing is None or (t.get("version") and not existing.get("version")) or t["confidence"] > existing["confidence"]:
            found[key] = t

    # Server header
    server = (headers.get("server") or "").strip()
    server_low = server.lower()
    if "nginx" in server_low:
        add(_mk("nginx", "web_server", f"Server: {server}", 0.9, "F5, Inc. (nginx)", _extract_version(server), "nginx"))
    if "apache" in server_low and "tomcat" not in server_low:
        add(_mk("Apache HTTP Server", "web_server", f"Server: {server}", 0.9, "Apache Software Foundation", _extract_version(server), "apache_http_server"))
    if "tomcat" in server_low:
        add(_mk("Apache Tomcat", "application_server", f"Server: {server}", 0.85, "Apache Software Foundation", _extract_version(server), "apache_tomcat"))
    if "microsoft-iis" in server_low:
        add(_mk("Microsoft IIS", "web_server", f"Server: {server}", 0.9, "Microsoft", _extract_version(server), "microsoft_iis"))
    if "gunicorn" in server_low:
        add(_mk("Gunicorn", "application_server", f"Server: {server}", 0.85, "Gunicorn", _extract_version(server)))
    if "cloudflare" in server_low:
        add(_mk("Cloudflare", "cdn", f"Server: {server}", 0.9, "Cloudflare, Inc."))
    if "openssl/" in server_low:
        add(_mk("OpenSSL", "cryptography", f"Server: {server}", 0.8, "OpenSSL Software Foundation", _extract_version(server_low.split("openssl/")[1]), "openssl"))

    # X-Powered-By
    xpb = headers.get("x-powered-by", "")
    if xpb:
        xpb_low = xpb.lower()
        if "php" in xpb_low:
            add(_mk("PHP", "programming_language", f"X-Powered-By: {xpb}", 0.9, "PHP Group", _extract_version(xpb), "php"))
        if "express" in xpb_low:
            add(_mk("Express", "web_framework", f"X-Powered-By: {xpb}", 0.9, "OpenJS Foundation", _extract_version(xpb)))
        if "asp.net" in xpb_low:
            add(_mk("ASP.NET", "web_framework", f"X-Powered-By: {xpb}", 0.9, "Microsoft", _extract_version(xpb)))
        if "next.js" in xpb_low:
            add(_mk("Next.js", "web_framework", f"X-Powered-By: {xpb}", 0.85, "Vercel", _extract_version(xpb)))

    # Hosting / CDN headers
    if headers.get("cf-ray"):
        add(_mk("Cloudflare", "cdn", "cf-ray response header present", 0.95, "Cloudflare, Inc."))
    if headers.get("x-vercel-id"):
        add(_mk("Vercel", "hosting", "x-vercel-id response header present", 0.95, "Vercel Inc."))
    if headers.get("x-nf-request-id"):
        add(_mk("Netlify", "hosting", "x-nf-request-id response header present", 0.95, "Netlify"))
    if headers.get("x-amz-cf-id") or "cloudfront" in headers.get("via", "").lower():
        add(_mk("Amazon CloudFront", "cdn", "CloudFront response headers present", 0.9, "Amazon Web Services"))
    if headers.get("x-fastly-request-id") or headers.get("x-served-by"):
        add(_mk("Fastly", "cdn", "Fastly response headers present", 0.9, "Fastly, Inc."))
    if headers.get("x-azure-ref") or headers.get("x-msedge-ref"):
        add(_mk("Microsoft Azure", "hosting", "Azure response headers present", 0.85, "Microsoft"))

    # Cookies
    if "phpsessid" in cookies.lower():
        add(_mk("PHP", "programming_language", "PHPSESSID cookie observed", 0.7, "PHP Group", None, "php"))
    if "asp.net_sessionid" in cookies.lower():
        add(_mk("ASP.NET", "web_framework", "ASP.NET_SessionId cookie observed", 0.75, "Microsoft"))
    if "jsessionid" in cookies.lower():
        add(_mk("Java", "runtime", "JSESSIONID cookie observed", 0.7, "Oracle"))
    if "csrftoken" in cookies.lower() and "django" in html.lower():
        add(_mk("Django", "web_framework", "csrftoken cookie and Django markers", 0.8, "Django Software Foundation"))
    if "laravel_session" in cookies.lower():
        add(_mk("Laravel", "web_framework", "laravel_session cookie observed", 0.8, "Laravel"))
    if "wp-settings" in cookies.lower() or "/wp-content/" in html or "/wp-includes/" in html:
        ver = None
        m = re.search(r"wordpress\s*([\d.]+)", generator_low)
        if m:
            ver = m.group(1)
        add(_mk("WordPress", "cms", "WordPress paths/cookies observed", 0.85, "WordPress Foundation", ver, "wordpress"))
    if "_shopify" in cookies.lower() or "cdn.shopify.com" in html:
        add(_mk("Shopify", "ecommerce", "Shopify assets or cookies observed", 0.9, "Shopify"))

    # Generator meta
    if generator:
        if "wordpress" in generator_low:
            add(_mk("WordPress", "cms", f"Generator: {generator}", 0.95, "WordPress Foundation", _extract_version(generator), "wordpress"))
        elif "drupal" in generator_low:
            add(_mk("Drupal", "cms", f"Generator: {generator}", 0.95, "Drupal Association", _extract_version(generator), "drupal"))
        elif "joomla" in generator_low:
            add(_mk("Joomla", "cms", f"Generator: {generator}", 0.95, "Open Source Matters", _extract_version(generator), "joomla"))
        elif "hugo" in generator_low:
            add(_mk("Hugo", "static_site_generator", f"Generator: {generator}", 0.9, "Hugo", _extract_version(generator)))
        elif "wix" in generator_low:
            add(_mk("Wix", "site_builder", f"Generator: {generator}", 0.9, "Wix"))
        elif "squarespace" in generator_low:
            add(_mk("Squarespace", "site_builder", f"Generator: {generator}", 0.9, "Squarespace"))
        else:
            add(_mk(generator.split()[0][:40], "technology", f"Generator: {generator}", 0.7, None, _extract_version(generator)))

    # Scripts and links
    script_srcs = [s.get("src") or "" for s in soup.find_all("script")]
    link_hrefs = [l.get("href") or "" for l in soup.find_all("link")]
    all_refs = " ".join(script_srcs + link_hrefs)
    lower_refs = all_refs.lower()

    jq = re.search(r"jquery[.@/-]?(\d+\.\d+(?:\.\d+)?)?", lower_refs)
    if jq or "jquery" in html[:200_000].lower():
        add(_mk("jQuery", "javascript_library", "jQuery script reference observed", 0.85, "OpenJS Foundation", jq.group(1) if jq and jq.group(1) else None, "jquery"))
    bs = re.search(r"bootstrap[.@/-]?(\d+\.\d+(?:\.\d+)?)?", lower_refs)
    if bs:
        add(_mk("Bootstrap", "ui_framework", "Bootstrap asset reference observed", 0.85, "Bootstrap", bs.group(1) if bs.group(1) else None, "bootstrap"))
    if "/_next/static/" in html or "__NEXT_DATA__" in html:
        add(_mk("Next.js", "web_framework", "Next.js static assets/__NEXT_DATA__ observed", 0.9, "Vercel"))
    if "/_nuxt/" in html or "__NUXT__" in html:
        add(_mk("Nuxt", "web_framework", "Nuxt static assets observed", 0.9, "NuxtLabs"))
    ng = re.search(r'ng-version=["\']([\d.]+)["\']', html)
    if ng or "ng-app" in html[:200_000]:
        add(_mk("Angular", "frontend_framework", "Angular markers observed", 0.9, "Google", ng.group(1) if ng else None))
    rj = re.search(r"react(?:-dom)?[.@/-]?(\d+\.\d+(?:\.\d+)?)?", lower_refs)
    if rj or "data-reactroot" in html or "__react" in html[:300_000]:
        add(_mk("React", "frontend_framework", "React asset or DOM markers observed", 0.85, "Meta", rj.group(1) if rj and rj.group(1) else None))
    vj = re.search(r"vue(?:\.runtime)?[.@/-]?(\d+\.\d+(?:\.\d+)?)?(?:\.min)?\.js", lower_refs)
    if vj or "data-v-" in html[:400_000]:
        add(_mk("Vue.js", "frontend_framework", "Vue.js asset or DOM markers observed", 0.85, "Evan You", vj.group(1) if vj and vj.group(1) else None))
    if "sites/default/files" in html and "drupal" in html.lower():
        add(_mk("Drupal", "cms", "Drupal site paths observed", 0.8, "Drupal Association", None, "drupal"))
    if "joomla" in html[:300_000].lower() and "joomla" not in found:
        add(_mk("Joomla", "cms", "Joomla markers observed", 0.75, "Open Source Matters", None, "joomla"))
    if "magento" in html[:400_000].lower() or "static/version" in html and "requirejs" in html.lower():
        add(_mk("Magento", "ecommerce", "Magento markers observed", 0.8, "Adobe", None))
    if "googletagmanager.com/gtm.js" in html or "gtm-" in html[:200_000].lower():
        add(_mk("Google Tag Manager", "analytics", "Google Tag Manager script observed", 0.85, "Google"))
    if "google-analytics.com" in html or "gtag/js" in html:
        add(_mk("Google Analytics", "analytics", "Google Analytics script observed", 0.85, "Google"))
    if soup.find("div", id="__next") is not None:
        add(_mk("Next.js", "web_framework", "Next.js root element observed", 0.8, "Vercel"))

    return list(found.values())


async def run(ctx: CollectorContext) -> CollectorResult:
    require_active(ctx, "Technology detection")
    services = (await ctx.session.execute(select(WebService).where(WebService.company_id == ctx.company_id))).scalars().all()
    if not services:
        raise CollectorError("No web responses are available. Web probing must succeed before technology detection.")

    # Choose the HTTPS response when present, otherwise HTTP. Keep the alternate
    # scheme so the collector can also read HTML when the preferred one has none.
    by_host: dict[str, WebService] = {}
    alternate: dict[str, WebService] = {}
    for svc in services:
        current = by_host.get(svc.hostname)
        if current is None:
            by_host[svc.hostname] = svc
        elif svc.scheme == "https":
            alternate[svc.hostname] = current
            by_host[svc.hostname] = svc
        else:
            alternate[svc.hostname] = svc

    observed = now()
    rows = 0
    host_summaries: list[dict[str, Any]] = []
    all_details: list[dict[str, Any]] = []
    for host, svc in sorted(by_host.items()):
        html = ""
        try:
            if svc.evidence_id:
                from ...models import Evidence

                ev = await ctx.session.get(Evidence, svc.evidence_id)
                if ev and ev.storage_uri:
                    raw = read_artifact(ev.storage_uri)
                    import json

                    snap = json.loads(raw.decode("utf-8"))
                    part = snap.get("https" if svc.scheme == "https" else "http") or {}
                    html = str(part.get("body_excerpt") or "")
                    if not html:
                        other = alternate.get(host)
                        if other is not None:
                            other_part = snap.get("https" if other.scheme == "https" else "http") or {}
                            html = str(other_part.get("body_excerpt") or "")
        except Exception:
            html = ""
        if not html:
            other = alternate.get(host)
            if other is not None:
                try:
                    from ..http_safe import safe_request

                    resp = await safe_request(other.final_url or other.url, timeout=8, max_bytes=400_000)
                    html = resp.text
                except Exception:
                    html = ""
        if not html:
            # Fall back to a fresh bounded request if the stored snapshot is not readable.
            try:
                from ..http_safe import safe_request

                resp = await safe_request(svc.final_url or svc.url, timeout=10, max_bytes=400_000)
                html = resp.text
            except Exception:
                html = ""
        techs = detect_technologies(svc.headers or {}, html, [svc.headers.get("set-cookie", "")] if svc.headers else [])
        host_evidence = await save_evidence(
            ctx.session,
            tenant_id=ctx.tenant_id,
            company_id=ctx.company_id,
            investigation_id=ctx.investigation_id,
            kind="technology_fingerprint",
            content={"hostname": host, "url": svc.final_url or svc.url, "headers_subset": {k: (svc.headers or {}).get(k) for k in ("server", "x-powered-by", "via", "cf-ray", "x-vercel-id", "x-nf-request-id", "x-amz-cf-id", "x-fastly-request-id")}, "html_excerpt": html[:6000], "detections": techs},
            source=svc.final_url or svc.url,
            discovery_method="header, cookie, meta generator and asset fingerprint analysis",
            asset=host,
        )
        for t in techs:
            version = t.get("version")
            dedupe_key = f"{host}|{t['name'].lower()}|{version or 'unversioned'}"[:300]
            await upsert(
                ctx.session,
                Technology,
                {
                    "tenant_id": ctx.tenant_id,
                    "company_id": ctx.company_id,
                    "investigation_id": ctx.investigation_id,
                    "hostname": host,
                    "dedupe_key": dedupe_key,
                    "name": t["name"],
                    "vendor": t.get("vendor"),
                    "version": version,
                    "category": t.get("category"),
                    "cpe": t.get("cpe"),
                    "confidence": float(t.get("confidence", 0.7)),
                    "evidence": t.get("evidence") or {},
                    "first_seen": observed,
                    "last_seen": observed,
                },
                ["company_id", "dedupe_key"],
                ["investigation_id", "name", "vendor", "version", "category", "cpe", "confidence", "evidence", "last_seen"],
            )
            rows += 1
            all_details.append({"hostname": host, "name": t["name"], "version": version, "category": t.get("category"), "confidence": t.get("confidence"), "cpe": t.get("cpe")})
        host_summaries.append({"hostname": host, "technologies": len(techs), "names": [t["name"] + (f" {t['version']}" if t.get("version") else "") for t in techs]})
        if techs:
            await add_finding(
                ctx,
                collector="technology",
                category="technology",
                title=f"{len(techs)} technolog{'y' if len(techs) == 1 else 'ies'} observed on {host}",
                description="Observed from public response headers and page markup: "
                + ", ".join(f"{t['name']} {t['version']}" if t.get("version") else t["name"] for t in techs)
                + ". Version detection is observational and does not by itself prove a vulnerability.",
                severity="info",
                confidence=0.8,
                asset=host,
                source=svc.final_url or svc.url,
                discovery_method="response fingerprinting (headers, cookies, HTML, asset names)",
                evidence_id=host_evidence.id,
                details={"technologies": [{"name": t["name"], "version": t.get("version"), "category": t.get("category"), "confidence": t.get("confidence"), "evidence": t.get("evidence")} for t in techs]},
            )

    if rows == 0:
        await add_finding(
            ctx,
            collector="technology",
            category="technology",
            title="No known technologies were fingerprinted",
            description="Web responses were available, but none of the configured fingerprints matched. This does not mean the stack is unknown or secure.",
            severity="info",
            confidence=0.6,
            asset=ctx.domain,
            source="DWI fingerprint engine",
            discovery_method="response fingerprinting",
        )
    add_timeline(ctx, "collector_completed", f"Technology collector saved {rows} technology observation(s) across {len(by_host)} host(s).")
    return CollectorResult(
        records=rows,
        source_meta={"hosts": len(by_host), "technologies": rows, "host_summaries": host_summaries},
    )
