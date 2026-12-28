from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CollectorDef:
    name: str
    label: str
    description: str
    depends_on: tuple[str, ...] = ()
    timeout_seconds: int = 120
    active_probe: bool = False


COLLECTORS: list[CollectorDef] = [
    CollectorDef("dns", "DNS intelligence", "A, AAAA, CNAME, MX, NS, TXT, SOA and CAA records over DNS-over-HTTPS.", timeout_seconds=90),
    CollectorDef("rdap", "WHOIS / RDAP", "Registration data through RDAP with WHOIS fallback and privacy redaction preserved.", timeout_seconds=90),
    CollectorDef("certificates", "Certificate transparency", "Certificates and names from Certificate Transparency logs.", timeout_seconds=120),
    CollectorDef("repositories", "Repository discovery", "Public GitHub and GitLab repositories related to the company.", timeout_seconds=90),
    CollectorDef("brand_intelligence", "Brand intelligence", "Lookalike candidate generation, DNS verification and multi-signal scoring.", timeout_seconds=150),
    CollectorDef("stakeholders", "Stakeholder references", "Lawfully accessible public leadership references and official links.", timeout_seconds=90),
    CollectorDef("subdomains", "Subdomain discovery", "Passive sources, DNS brute force with wildcard detection, DNS resolution and classification.", depends_on=("certificates",), timeout_seconds=240),
    CollectorDef("web_status", "Web status & security", "Controlled HTTP/TLS probing, redirects, page metadata and security headers.", depends_on=("dns", "subdomains"), timeout_seconds=360, active_probe=True),
    CollectorDef("ports", "Ports & services", "Authorized, rate-limited TCP connect scan of the top 100 ports with service identification.", depends_on=("dns", "subdomains"), timeout_seconds=300, active_probe=True),
    CollectorDef("technology", "Technology detection", "Evidence-based web server, framework, CMS, JavaScript and hosting fingerprinting across all probed subdomain web applications.", depends_on=("web_status",), timeout_seconds=180, active_probe=True),
    CollectorDef("urls", "URLs & sitemap", "robots.txt, sitemap.xml, bounded page links and public JavaScript references.", depends_on=("web_status",), timeout_seconds=120, active_probe=True),
    CollectorDef("public_exposure", "Public exposure search", "Public documents, image references and indexed pages found with SearXNG (PDFs, office files, spreadsheets and brand-related images).", timeout_seconds=180),
    CollectorDef("logo_protection", "Logo protection", "Finds the official company logo and searches the web and lookalike pages for fake or lookalike logos using 64-bit perceptual hash comparison.", depends_on=("brand_intelligence", "public_exposure"), timeout_seconds=240),
    CollectorDef("ip_intelligence", "IP intelligence", "ASN, network prefix, hosting organization, reverse DNS and geolocation.", depends_on=("dns", "subdomains"), timeout_seconds=120),
    CollectorDef("vulnerabilities", "Vulnerability correlation", "Version-aware CPE matching against NVD with CISA KEV and CWE metadata.", depends_on=("technology",), timeout_seconds=150),
    CollectorDef("correlation", "Correlation & risk", "Asset graph, technology intelligence, consolidated profile and evidence-based risk assessment.", depends_on=("dns", "rdap", "certificates", "repositories", "brand_intelligence", "stakeholders", "subdomains", "web_status", "ports", "technology", "urls", "public_exposure", "logo_protection", "ip_intelligence", "vulnerabilities"), timeout_seconds=90),
]

COLLECTOR_MAP = {c.name: c for c in COLLECTORS}
COLLECTOR_NAMES = [c.name for c in COLLECTORS]
TERMINAL_JOB_STATUSES = {"completed", "partial", "failed", "not_configured", "cancelled"}


async def dispatch(name: str, ctx):
    from . import brand, certificates, correlation, dns, ip_intel, logo_protection, ports, public_exposure, rdap, repositories, stakeholders, subdomains, technology, urls, vulnerabilities, web_status

    registry = {
        "dns": dns.run,
        "rdap": rdap.run,
        "certificates": certificates.run,
        "subdomains": subdomains.run,
        "ip_intelligence": ip_intel.run,
        "web_status": web_status.run,
        "ports": ports.run,
        "technology": technology.run,
        "urls": urls.run,
        "public_exposure": public_exposure.run,
        "logo_protection": logo_protection.run,
        "repositories": repositories.run,
        "stakeholders": stakeholders.run,
        "vulnerabilities": vulnerabilities.run,
        "brand_intelligence": brand.run,
        "correlation": correlation.run,
    }
    return await registry[name](ctx)
