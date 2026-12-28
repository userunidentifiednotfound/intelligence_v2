from __future__ import annotations

import asyncio
import re
import shutil
import time
from collections import defaultdict
from typing import Any

import httpx
from sqlalchemy import select

from ...config import get_settings
from ...models import ApiIntegration, Certificate, Subdomain
from ..domain import DomainValidationError, is_subdomain_of, normalize_domain
from ..evidence import save_evidence
from ..http_safe import USER_AGENT
from ..network_intel import resolve_ips
from ..providers import get_integration, effective_credentials
from .base import CollectorContext, CollectorError, CollectorResult, add_finding, add_timeline, now, upsert

CLASSIFICATION_RULES = [
    ("mail", ("mail", "smtp", "imap", "pop", "webmail", "mx")),
    ("authentication", ("auth", "sso", "login", "oauth", "idp", "accounts", "signin")),
    ("vpn-remote-access", ("vpn", "remote", "rdp", "citrix", "gateway")),
    ("administration", ("admin", "manage", "dashboard", "control", "internal", "intranet")),
    ("development", ("dev", "test", "staging", "stage", "qa", "uat", "preprod", "sandbox")),
    ("source-code", ("git", "gitlab", "github", "jenkins", "ci", "build", "jira", "confluence")),
    ("api", ("api", "graphql", "rest", "ws", "gateway")),
    ("content-delivery", ("cdn", "static", "assets", "img", "media", "files")),
    ("documentation", ("docs", "doc", "help", "support", "kb", "wiki", "status")),
    ("portal", ("portal", "app", "my", "customer", "client", "partner")),
]
SENSITIVE_CLASSES = {"vpn-remote-access", "administration", "development", "source-code"}

# Common hostname labels used for DNS brute force. Each label is resolved against the
# company domain so live subdomains that no passive source knows are still found.
BRUTE_LABELS: tuple[str, ...] = (
    "www", "www2", "web", "web1", "web2", "mail", "mail2", "mailer", "webmail", "email", "smtp", "imap", "pop", "pop3",
    "mx", "mx1", "mx2", "exchange", "owa", "autodiscover", "autoconfig", "ews", "m", "mobile", "wap", "sms",
    "ftp", "ftp2", "sftp", "cpanel", "cpcalendars", "cpcontacts", "whm", "webdisk", "plesk", "hosting",
    "dns", "dns1", "dns2", "dns3", "dns4", "ns", "ns1", "ns2", "ns3", "ns4", "ntp",
    "vpn", "vpn2", "sslvpn", "remote", "rdp", "citrix", "vdi", "gateway", "gw", "proxy", "firewall",
    "portal", "portal2", "my", "customer", "customers", "client", "clients", "partner", "partners", "vendor", "vendors",
    "admin", "admin2", "administrator", "manage", "management", "manager", "console", "control", "panel", "dashboard", "dash",
    "internal", "intranet", "intranet2", "extranet", "corp", "home", "office", "staff", "employees", "hr", "hrm", "hris",
    "erp", "erp2", "crm", "crm2", "sap", "oracle", "netsuite", "salesforce", "sso", "sso2", "sso3", "login", "login2",
    "signin", "signon", "auth", "auth2", "oauth", "idp", "id", "okta", "adfs", "ldap", "mfa", "2fa", "pass", "password",
    "api", "api2", "api3", "api-dev", "api-test", "api-staging", "graphql", "rest", "ws", "wss", "grpc", "socket",
    "dev", "dev1", "dev2", "development", "test", "test1", "test2", "testing", "qa", "qa2", "uat", "uat2", "sit", "stage",
    "staging", "staging2", "staging3", "preprod", "pre", "prod", "production", "prod2", "demo", "sandbox", "beta", "alpha",
    "preview", "review", "old", "new", "legacy", "backup", "backups", "bak",
    "git", "gitlab", "github", "bitbucket", "svn", "repo", "repos", "registry", "jenkins", "ci", "build", "jira", "confluence",
    "wiki", "kb", "docs", "doc", "documentation", "help", "support", "status", "health", "monitoring", "monitor", "metrics",
    "grafana", "kibana", "nagios", "zabbix", "prometheus", "logs", "log", "syslog", "analytics", "tracking",
    "cdn", "cdn2", "static", "static2", "assets", "img", "images", "image", "media", "files", "file", "download", "downloads",
    "video", "videos", "stream", "live", "upload", "uploads", "s3", "storage", "cloud", "aws", "azure", "gcp", "vps",
    "app", "app2", "apps", "shop", "store", "ecommerce", "cart", "checkout", "pay", "payment", "payments", "billing", "invoice",
    "accounts", "account", "finance", "sales", "marketing", "campaign", "newsletter", "lists", "news", "events", "press", "about",
    "contact", "info", "feedback", "survey", "forms", "register", "signup", "verify", "careers", "jobs", "blog", "forum", "community",
    "chat", "go", "link", "links", "redirect", "url", "short", "tv", "radio", "cctv", "camera", "iot", "pos",
    "db", "database", "sql", "mysql", "postgres", "redis", "cache", "queue", "worker", "cron", "etl", "bi", "reports", "report",
    "docker", "k8s", "kubernetes", "openshift", "rancher", "kube", "jenkins2", "training", "lms", "elearning", "knowledgebase",
    "meet", "zoom", "conference", "teams", "sharepoint", "onedrive", "o365", "office365", "skype", "lync",
    "dwi-www", "devops", "ops", "noc", "security", "sec", "soc", "cert", "pki", "acme", "ca",
)


def classify(label: str) -> str:
    low = label.lower()
    for name, keywords in CLASSIFICATION_RULES:
        for kw in keywords:
            if low == kw or low.startswith(kw + "-") or low.startswith(kw + ".") or kw in low.split("-"):
                return name
    return "general"


async def _hackertarget(domain: str) -> tuple[dict[str, set[str]], str | None]:
    found: dict[str, set[str]] = defaultdict(set)
    try:
        async with httpx.AsyncClient(timeout=10, headers={"User-Agent": USER_AGENT}) as client:
            r = await client.get("https://api.hackertarget.com/hostsearch/", params={"q": domain})
        if r.status_code != 200 or "error" in r.text[:80].lower() or "API count exceeded" in r.text:
            return {}, f"unavailable (HTTP {r.status_code})."
        for line in r.text.splitlines()[:300]:
            parts = line.strip().split(",")
            if not parts or not parts[0]:
                continue
            host = parts[0].strip().lower().rstrip(".")
            found[host].add("hackertarget")
    except httpx.HTTPError as exc:
        return {}, f"failed: {exc.__class__.__name__}"
    return found, None


async def _rapiddns(domain: str) -> tuple[dict[str, set[str]], str | None]:
    found: dict[str, set[str]] = defaultdict(set)
    try:
        async with httpx.AsyncClient(timeout=15, headers={"User-Agent": USER_AGENT}, follow_redirects=True) as client:
            r = await client.get(f"https://rapiddns.io/subdomain/{domain}", params={"full": "1"})
        if r.status_code != 200:
            return {}, f"unavailable (HTTP {r.status_code})."
        for host in set(re.findall(r"([A-Za-z0-9._-]+\." + re.escape(domain) + r")", r.text)):
            found[host.lower().rstrip(".")].add("rapiddns")
    except httpx.HTTPError as exc:
        return {}, f"failed: {exc.__class__.__name__}"
    return found, None


async def _certspotter(domain: str) -> tuple[dict[str, set[str]], str | None]:
    """Hostnames from the CertSpotter Certificate Transparency API (no key, dns_names only)."""
    found: dict[str, set[str]] = defaultdict(set)
    last_error: str | None = None
    after: str | None = None
    try:
        async with httpx.AsyncClient(timeout=15, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
            for page in range(5):
                params: dict[str, Any] = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
                if after:
                    params["after"] = after
                r = await client.get("https://api.certspotter.com/v1/issuances", params=params)
                if r.status_code == 429:
                    last_error = "rate limit reached (HTTP 429)."
                    break
                if r.status_code != 200:
                    last_error = f"unavailable (HTTP {r.status_code})."
                    if r.status_code >= 500:
                        await asyncio.sleep(1)
                        continue
                    break
                try:
                    rows = r.json()
                except ValueError:
                    last_error = "returned invalid JSON."
                    break
                if not isinstance(rows, list):
                    last_error = "returned an unexpected response."
                    break
                for row in rows:
                    for raw in row.get("dns_names") or []:
                        host = str(raw).strip().lower().rstrip(".")
                        if host.startswith("*."):
                            host = host[2:]
                        if host:
                            found[host].add("certspotter")
                if len(rows) < 100 or page == 4:
                    break
                last_id = rows[-1].get("id")
                if not last_id:
                    break
                after = str(last_id)
    except httpx.HTTPError as exc:
        if not found:
            return {}, f"failed: {exc.__class__.__name__}"
    if last_error and not found:
        return {}, last_error
    return found, None


async def _crtsh(domain: str) -> tuple[dict[str, set[str]], str | None]:
    found: dict[str, set[str]] = defaultdict(set)
    last_error: str | None = None
    for attempt in range(3):
        try:
            async with httpx.AsyncClient(timeout=15, headers={"User-Agent": USER_AGENT}) as client:
                r = await client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
            if r.status_code != 200:
                last_error = f"unavailable (HTTP {r.status_code})."
                if r.status_code < 500 and r.status_code != 429:
                    break
                await asyncio.sleep(1.5)
                continue
            try:
                data = r.json()
            except ValueError:
                last_error = "returned invalid JSON."
                await asyncio.sleep(1.5)
                continue
            for row in data or []:
                for field in ("name_value", "common_name"):
                    value = row.get(field)
                    if not value:
                        continue
                    for line in str(value).splitlines():
                        host = line.strip().lower().rstrip(".")
                        if host.startswith("*."):
                            host = host[2:]
                        if host:
                            found[host].add("crt.sh")
            return found, None
        except (httpx.HTTPError, httpx.TimeoutException) as exc:
            last_error = f"failed: {exc.__class__.__name__}"
            await asyncio.sleep(1.5)
            continue
    return (found if found else {}), last_error


async def _subdomain_center(domain: str) -> tuple[dict[str, set[str]], str | None]:
    """Free passive DNS aggregation API. Slow and sometimes unavailable, so bounded by the caller."""
    found: dict[str, set[str]] = defaultdict(set)
    try:
        async with httpx.AsyncClient(timeout=20, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
            r = await client.get("https://api.subdomain.center/", params={"domain": domain})
        if r.status_code != 200:
            return {}, f"unavailable (HTTP {r.status_code})."
        try:
            data = r.json()
        except ValueError:
            return {}, "returned invalid JSON."
        if isinstance(data, dict):
            data = data.get("subdomains") or []
        if not isinstance(data, list):
            return {}, "returned an unexpected response."
        for raw in data:
            host = str(raw).strip().lower().rstrip(".")
            if host.startswith("*."):
                host = host[2:]
            if host:
                found[host].add("subdomain.center")
    except httpx.HTTPError as exc:
        return {}, f"failed: {exc.__class__.__name__}"
    return found, None


async def _bruteforce(domain: str, known_ips: dict[str, list[str]] | None = None) -> tuple[dict[str, set[str]], str | None]:
    """DNS brute force: resolve common labels under the domain.

    Only hosts with real answers are returned. When the domain has a wildcard DNS
    record, hosts that return only the wildcard address(es) are dropped so fake names
    are not stored as assets.
    """
    found: dict[str, set[str]] = defaultdict(set)
    sem = asyncio.Semaphore(24)

    async def lookup(host: str) -> tuple[str, list[str]]:
        async with sem:
            try:
                return host, await asyncio.wait_for(resolve_ips(host), timeout=8.0)
            except Exception:
                return host, []

    probes = await asyncio.gather(*(lookup(f"dwi-wildcard-probe-{n}.{domain}") for n in (1, 2)))
    wildcard_ips: set[str] = set()
    for _host, ips in probes:
        wildcard_ips.update(ips)

    results = await asyncio.gather(*(lookup(f"{label}.{domain}") for label in BRUTE_LABELS))
    for host, ips in results:
        if not ips:
            continue
        if wildcard_ips and set(ips).issubset(wildcard_ips):
            continue
        found[host].add("dns_bruteforce")
        if known_ips is not None:
            known_ips[host] = ips
    return found, None


def _find_binary(provider: str, default: str, config: dict[str, Any]) -> str | None:
    configured = config.get("binary_path")
    if configured:
        return str(configured) if shutil.which(str(configured)) or str(configured).startswith("/") else None
    return shutil.which(default)


async def _run_subfinder(domain: str, binary: str) -> tuple[list[str], str | None]:
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "-d", domain, "-silent", "-timeout", "25",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=45)
        except asyncio.TimeoutError:
            proc.kill()
            return [], "Subfinder timed out."
        names = [line.strip().lower() for line in out.decode("utf-8", "replace").splitlines() if line.strip()]
        return names[:1000], None
    except OSError as exc:
        return [], f"Subfinder could not run: {exc.__class__.__name__}"


async def _run_amass(domain: str, binary: str) -> tuple[list[str], str | None]:
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "enum", "-passive", "-d", domain, "-timeout", "1",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=50)
        except asyncio.TimeoutError:
            proc.kill()
            return [], "Amass timed out."
        names: list[str] = []
        for line in out.decode("utf-8", "replace").splitlines():
            token = line.strip().split()[0] if line.strip() else ""
            if domain in token and re.match(r"^[A-Za-z0-9_.*-]+$", token):
                names.append(token.strip(".").lower())
        return names[:1000], None
    except OSError as exc:
        return [], f"Amass could not run: {exc.__class__.__name__}"


async def run(ctx: CollectorContext) -> CollectorResult:
    candidates: dict[str, set[str]] = defaultdict(set)
    hints: dict[str, set[str]] = defaultdict(set)
    errors: list[str] = []
    sources: set[str] = set()

    # 1) Names from certificates already persisted by the certificate collector.
    certs = (await ctx.session.execute(select(Certificate).where(Certificate.company_id == ctx.company_id))).scalars().all()
    for cert in certs:
        for raw in cert.san or []:
            host = str(raw).lower().rstrip(".")
            if host.startswith("*."):
                host = host[2:]
            if host:
                candidates[host].add("certificate_transparency")
    if certs:
        sources.add("certificate_transparency")

    # 2) Public passive sources. Run them in parallel with a bounded timeout so one slow
    # or unavailable provider cannot starve the rest or push the job past its time limit.
    brute_ips: dict[str, list[str]] = {}
    passive_sources: tuple[tuple[str, Any, str, float], ...] = (
        ("HackerTarget", _hackertarget, "hackertarget", 15.0),
        ("RapidDNS", _rapiddns, "rapiddns", 20.0),
        ("CertSpotter", _certspotter, "certspotter", 28.0),
        ("crt.sh", _crtsh, "crt.sh", 35.0),
        ("subdomain.center", _subdomain_center, "subdomain.center", 30.0),
        ("DNS brute force", lambda d: _bruteforce(d, brute_ips), "dns_bruteforce", 55.0),
    )

    async def query(provider: str, runner, source_name: str, timeout: float) -> tuple[str, str, dict[str, set[str]], str | None]:
        try:
            result, err = await asyncio.wait_for(runner(ctx.domain), timeout=timeout)
        except asyncio.TimeoutError:
            return provider, source_name, {}, "timed out."
        except Exception as exc:  # keep other sources usable even if one parser breaks
            return provider, source_name, {}, f"failed: {exc.__class__.__name__}"
        return provider, source_name, result, err

    passive_results = await asyncio.gather(*(query(*spec) for spec in passive_sources))
    for provider, source_name, result, err in passive_results:
        if err:
            errors.append(f"{provider}: {err}")
        if result:
            sources.add(source_name)
            for host, srcs in result.items():
                candidates[host].update(srcs)
    # 3) Optional binaries.
    settings = get_settings()
    for provider, default, runner in (("subfinder", "subfinder", _run_subfinder), ("amass", "amass", _run_amass)):
        integration = await ctx.session.get(ApiIntegration, provider)
        config = (integration.config if integration else {}) or {}
        binary = _find_binary(provider, default, config)
        if not binary:
            continue
        names, err = await runner(ctx.domain, binary)
        if err:
            errors.append(f"{provider}: {err}")
        if names:
            sources.add(provider)
            for raw in names:
                candidates[raw].add(provider)

    # Normalize, validate and scope candidates.
    scoped: dict[str, set[str]] = defaultdict(set)
    rejected = 0
    for raw_host, srcs in candidates.items():
        if not raw_host or raw_host == ctx.domain:
            continue
        try:
            host = normalize_domain(raw_host, strip_www=False)
        except DomainValidationError:
            rejected += 1
            continue
        if host == ctx.domain or not is_subdomain_of(host, ctx.domain):
            rejected += 1
            continue
        scoped[host].update(srcs)

    contributing = {src for srcs in scoped.values() for src in srcs}
    if not scoped and errors:
        raise CollectorError("Subdomain discovery failed. " + "; ".join(errors))

    # Cap resolution work for very large estates; report truncation honestly.
    # Hosts seen by more sources are resolved first so the best candidates are never cut.
    ordered_hosts = sorted(scoped.keys(), key=lambda h: (-len(scoped[h]), h))[:800]
    truncated = len(scoped) > len(ordered_hosts)
    sem = asyncio.Semaphore(24)
    deadline = time.monotonic() + 135.0
    deferred: set[str] = set()

    async def resolve(host: str) -> tuple[str, list[str]]:
        async with sem:
            if host in brute_ips:
                return host, list(brute_ips[host])
            remaining = deadline - time.monotonic()
            if remaining <= 1.0:
                deferred.add(host)
                return host, []
            try:
                return host, await asyncio.wait_for(resolve_ips(host), timeout=min(17.0, remaining))
            except asyncio.TimeoutError:
                if time.monotonic() >= deadline - 0.5:
                    # Time budget ran out before DNS was checked; do not report as "unresolved".
                    deferred.add(host)
                return host, []
            except Exception:
                return host, []

    resolved = await asyncio.gather(*(resolve(h) for h in ordered_hosts))
    observed = now()
    resolved_count = 0
    records = 0
    # subdomain.center returns passive-DNS scanner noise (random labels and probe
    # names). A name from that source alone that does not resolve now is not stored,
    # so it does not clutter the asset list as an unresolved subdomain.
    dropped = {
        host
        for host, ips in resolved
        if not ips and host not in deferred and scoped[host] == {"subdomain.center"}
    }
    for host, ips in resolved:
        if host in dropped:
            continue
        sources_for_host = scoped[host]
        status = "resolved" if ips else ("candidate" if host in deferred else "unresolved")
        if ips:
            resolved_count += 1
        label = host.split(".")[0]
        classification = classify(label)
        if "hackertarget" in sources_for_host:
            confidence = 0.85 if ips else 0.65
        elif len(sources_for_host) >= 2:
            confidence = 0.9 if ips else 0.7
        else:
            confidence = 0.8 if ips else 0.55
        if ips:
            confidence = min(0.98, confidence + 0.05)
        state = "Observed" if ips else "Candidate"
        await upsert(
            ctx.session,
            Subdomain,
            {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "subdomain": host,
                "source": ",".join(sorted(sources_for_host))[:120],
                "resolution_status": status,
                "ip_addresses": ips,
                "http_status": None,
                "first_seen": observed,
                "last_seen": observed,
                "confidence": round(confidence, 2),
                "verification_state": state,
                "classification": classification,
            },
            ["company_id", "subdomain"],
            ["investigation_id", "source", "resolution_status", "ip_addresses", "last_seen", "confidence", "verification_state", "classification"],
        )
        records += 1

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="subdomain_candidates",
        content={
            "domain": ctx.domain,
            "candidates": [{"subdomain": h, "sources": sorted(scoped[h]), "resolved": dict(resolved).get(h, []), "deferred": h in deferred} for h in ordered_hosts if h not in dropped],
            "truncated": truncated,
            "errors": errors,
        },
        source=", ".join(sorted(sources)) or "none",
        discovery_method="certificate SAN aggregation, CertSpotter, passive host search APIs, DNS brute force and optional subdomain binaries",
        asset=ctx.domain,
    )
    if records:
        await add_finding(
            ctx,
            collector="subdomains",
            category="attack_surface",
            title=f"{records} subdomain candidate(s) discovered, {resolved_count} resolve in DNS",
            description=f"Sources: {', '.join(sorted(sources)) or 'none'}. {max(0, len(scoped) - len(ordered_hosts))} candidate(s) were not resolved in this run because of the {len(ordered_hosts)}-host bound."
            + (f" {len(deferred)} candidate(s) were not resolved before the time limit." if deferred else "")
            + (" Some sources failed: " + "; ".join(errors) if errors else ""),
            severity="info",
            confidence=0.85,
            asset=ctx.domain,
            source=", ".join(sorted(sources)) or "public sources",
            discovery_method="certificate SANs, CertSpotter, hackertarget hostsearch, rapid DNS, DNS brute force and optional subfinder/amass",
            evidence_id=evidence.id,
            details={"candidates": len(scoped), "resolved": resolved_count, "processed": records, "deferred": len(deferred), "truncated": truncated, "rejected": rejected, "dropped_noise": len(dropped), "sources": sorted(sources), "errors": errors},
        )
        sensitive = [h for h in ordered_hosts if classify(h.split(".")[0]) in SENSITIVE_CLASSES and dict(resolved).get(h)]
        for host in sensitive[:20]:
            cls = classify(host.split(".")[0])
            await add_finding(
                ctx,
                collector="subdomains",
                category="attack_surface",
                title=f"Externally resolving {cls} hostname: {host}",
                description=f"The hostname {host} resolves in public DNS and its name suggests a {cls} function. Review whether it should be publicly reachable and whether it is protected by strong authentication.",
                severity="low",
                confidence=0.55,
                risk_score=25,
                verification_state="Observed",
                asset=host,
                source=",".join(sorted(scoped[host])),
                discovery_method="subdomain classification",
                evidence_id=evidence.id,
                details={"classification": cls, "ip_addresses": dict(resolved).get(host, [])},
            )
    add_timeline(ctx, "collector_completed", f"Subdomain collector evaluated {records} candidate(s).")
    # A dead optional source does not make a result partial when at least two independent
    # sources contributed. The failure is still reported in the finding and source_meta.
    partial = bool(errors and len(contributing) < 2)
    return CollectorResult(
        records=records,
        partial=partial,
        error=("Optional sources failed: " + "; ".join(errors)) if partial and errors else None,
        source_meta={"sources": sorted(sources), "candidates": len(scoped), "resolved": resolved_count, "deferred": len(deferred), "truncated": truncated, "dropped_noise": len(dropped), "errors": errors},
    )
