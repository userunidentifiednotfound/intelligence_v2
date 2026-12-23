from __future__ import annotations

import asyncio
import re
import shutil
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
from .base import CollectorContext, CollectorResult, add_finding, add_timeline, now, upsert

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
            return {}, f"HackerTarget unavailable (HTTP {r.status_code})."
        for line in r.text.splitlines()[:300]:
            parts = line.strip().split(",")
            if not parts or not parts[0]:
                continue
            host = parts[0].strip().lower().rstrip(".")
            found[host].add("hackertarget")
    except httpx.HTTPError as exc:
        return {}, f"HackerTarget failed: {exc.__class__.__name__}"
    return found, None


async def _rapiddns(domain: str) -> tuple[dict[str, set[str]], str | None]:
    found: dict[str, set[str]] = defaultdict(set)
    try:
        async with httpx.AsyncClient(timeout=15, headers={"User-Agent": USER_AGENT}, follow_redirects=True) as client:
            r = await client.get(f"https://rapiddns.io/subdomain/{domain}", params={"full": "1"})
        if r.status_code != 200:
            return {}, f"RapidDNS unavailable (HTTP {r.status_code})."
        import re
        for host in set(re.findall(r"([A-Za-z0-9._-]+\." + re.escape(domain) + r")", r.text)):
            found[host.lower().rstrip(".")].add("rapiddns")
    except httpx.HTTPError as exc:
        return {}, f"RapidDNS failed: {exc.__class__.__name__}"
    return found, None


async def _crtsh(domain: str) -> tuple[dict[str, set[str]], str | None]:
    found: dict[str, set[str]] = defaultdict(set)
    last_error: str | None = None
    for attempt in range(3):
        try:
            async with httpx.AsyncClient(timeout=60, headers={"User-Agent": USER_AGENT}) as client:
                r = await client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
            if r.status_code != 200:
                last_error = f"crt.sh unavailable (HTTP {r.status_code})."
                await asyncio.sleep(2)
                continue
            try:
                data = r.json()
            except ValueError:
                last_error = "crt.sh returned invalid JSON."
                await asyncio.sleep(2)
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
            last_error = f"crt.sh failed: {exc.__class__.__name__}"
            await asyncio.sleep(2)
            continue
    return found if found else {}, last_error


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

    # 2) Public host search APIs (passive).
    ht, ht_error = await _hackertarget(ctx.domain)
    if ht_error:
        errors.append(ht_error)
    for host, srcs in ht.items():
        candidates[host].update(srcs)
    if ht:
        sources.add("hackertarget")

    for provider, runner, source_name in (
        ("RapidDNS", _rapiddns, "rapiddns"),
        ("crt.sh", _crtsh, "crt.sh"),
    ):
        result, err = await runner(ctx.domain)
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

    # Cap resolution work for very large estates; report truncation honestly.
    ordered_hosts = sorted(scoped.keys())[:300]
    truncated = len(scoped) > len(ordered_hosts)
    sem = asyncio.Semaphore(12)

    async def resolve(host: str) -> tuple[str, list[str]]:
        async with sem:
            try:
                return host, await asyncio.wait_for(resolve_ips(host), timeout=12)
            except Exception:
                return host, []

    resolved = await asyncio.gather(*(resolve(h) for h in ordered_hosts))
    observed = now()
    resolved_count = 0
    records = 0
    for host, ips in resolved:
        sources_for_host = scoped[host]
        status = "resolved" if ips else "unresolved"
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
            "candidates": [{"subdomain": h, "sources": sorted(scoped[h]), "resolved": dict(resolved).get(h, [])} for h in ordered_hosts],
            "truncated": truncated,
            "errors": errors,
        },
        source=", ".join(sorted(sources)) or "none",
        discovery_method="certificate SAN aggregation, passive host search and optional subdomain binaries",
        asset=ctx.domain,
    )
    if records:
        await add_finding(
            ctx,
            collector="subdomains",
            category="attack_surface",
            title=f"{records} subdomain candidate(s) discovered, {resolved_count} resolve in DNS",
            description=f"Sources: {', '.join(sorted(sources)) or 'none'}. {max(0, len(scoped) - len(ordered_hosts))} candidate(s) were not resolved in this run because of the {len(ordered_hosts)}-host bound."
            + (" Some sources failed: " + "; ".join(errors) if errors else ""),
            severity="info",
            confidence=0.85,
            asset=ctx.domain,
            source=", ".join(sorted(sources)) or "public sources",
            discovery_method="certificate SANs, hackertarget hostsearch, optional subfinder/amass",
            evidence_id=evidence.id,
            details={"candidates": len(scoped), "resolved": resolved_count, "processed": records, "truncated": truncated, "rejected": rejected, "sources": sorted(sources), "errors": errors},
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
    return CollectorResult(
        records=records,
        partial=bool(errors and records),
        error=("Optional sources failed: " + "; ".join(errors)) if errors and records else None,
        source_meta={"sources": sorted(sources), "candidates": len(scoped), "resolved": resolved_count, "truncated": truncated, "errors": errors},
    )
