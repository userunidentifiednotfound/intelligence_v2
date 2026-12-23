from __future__ import annotations

import asyncio
import json
import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..models import ApiIntegration, BreachProviderStatus, BreachSource, CollectionWorker, ProviderStatus
from ..security import decrypt_secret, encrypt_secret

USER_AGENT = "DWI-Intelligence/1.0 (+authorized security research)"


@dataclass(frozen=True)
class ProviderDef:
    provider: str
    display_name: str
    category: str
    description: str
    mode: str  # builtin | binary | api_key | endpoint | optional_token
    credential_fields: tuple[str, ...] = ()
    optional_credential_fields: tuple[str, ...] = ()
    config_fields: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    binary: str | None = None
    env_fallbacks: dict[str, str] = field(default_factory=dict)


CATEGORY_LABELS = {
    "domain_infrastructure": "Domain & Infrastructure",
    "vulnerability_intelligence": "Vulnerability Intelligence",
    "threat_intelligence": "Threat Intelligence",
    "breach_intelligence": "Breach Intelligence",
    "repositories": "Repositories",
    "ai": "AI",
    "dark_web": "Dark Web",
}

PROVIDERS: list[ProviderDef] = [
    # Domain & infrastructure
    ProviderDef("dns", "DNS over HTTPS", "domain_infrastructure",
                "Live DNS resolution using Google Public DNS over HTTPS. Built in.", "builtin",
                capabilities=("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR")),
    ProviderDef("rdap", "RDAP", "domain_infrastructure",
                "Registration data from the Registration Data Access Protocol via rdap.org. Built in.", "builtin",
                capabilities=("registrar", "dates", "nameservers", "status", "redacted registrant")),
    ProviderDef("crt", "Certificate Transparency", "domain_infrastructure",
                "Certificate and hostname discovery from crt.sh with CertSpotter fallback. Built in.", "builtin",
                capabilities=("certificates", "SAN", "subdomain candidates")),
    ProviderDef("searxng", "SearXNG Search", "domain_infrastructure",
                "SearXNG metasearch endpoint for public documents, image references and web search. Set the base URL of your SearXNG instance (JSON output enabled).", "builtin",
                config_fields=("base_url",), capabilities=("web search", "exposed documents", "image search")),
    ProviderDef("subfinder", "Subfinder", "domain_infrastructure",
                "Passive subdomain enumeration binary. Optional: the built-in discovery sources run without it.", "binary",
                config_fields=("binary_path",), binary="subfinder", capabilities=("passive subdomain enum",)),
    ProviderDef("amass", "Amass", "domain_infrastructure",
                "OWASP Amass passive enumeration binary. Optional.", "binary",
                config_fields=("binary_path",), binary="amass", capabilities=("passive subdomain enum",)),
    ProviderDef("httpx_tool", "HTTPX", "domain_infrastructure",
                "ProjectDiscovery HTTPX probing binary. Optional: the built-in controlled HTTP prober runs without it.", "binary",
                config_fields=("binary_path",), binary="httpx", capabilities=("HTTP probe", "TLS metadata")),
    ProviderDef("naabu", "Naabu", "domain_infrastructure",
                "ProjectDiscovery Naabu port scanner binary. Optional: the built-in safe TCP connect scanner runs without it.", "binary",
                config_fields=("binary_path",), binary="naabu", capabilities=("port discovery",)),
    ProviderDef("katana", "Katana", "domain_infrastructure",
                "ProjectDiscovery Katana crawler binary. Optional: the built-in bounded crawler runs without it.", "binary",
                config_fields=("binary_path",), binary="katana", capabilities=("web crawling", "endpoint discovery")),
    # Vulnerability intelligence
    ProviderDef("nvd", "NVD", "vulnerability_intelligence",
                "NIST National Vulnerability Database CVE API 2.0. Built in. An API key raises rate limits.", "builtin",
                optional_credential_fields=("api_key",), capabilities=("CVE", "CVSS", "CPE", "CWE")),
    ProviderDef("cisa_kev", "CISA KEV", "vulnerability_intelligence",
                "CISA Known Exploited Vulnerabilities catalog. Built in.", "builtin",
                capabilities=("known exploitation", "ransomware campaign flag")),
    ProviderDef("mitre_attack", "MITRE ATT&CK", "vulnerability_intelligence",
                "MITRE ATT&CK Enterprise knowledge base. Built in.", "builtin",
                capabilities=("tactics", "techniques")),
    ProviderDef("cwe", "MITRE CWE", "vulnerability_intelligence",
                "Common Weakness Enumeration API. Built in.", "builtin", capabilities=("weakness metadata",)),
    ProviderDef("capec", "MITRE CAPEC", "vulnerability_intelligence",
                "Common Attack Pattern Enumerations and Classifications. Built in.", "builtin",
                capabilities=("attack patterns",)),
    # Threat intelligence
    ProviderDef("virustotal", "VirusTotal", "threat_intelligence",
                "Multi-engine file and IOC reputation API v3.", "api_key",
                credential_fields=("api_key",), capabilities=("IP", "domain", "URL", "hash reputation")),
    ProviderDef("abuseipdb", "AbuseIPDB", "threat_intelligence",
                "IP abuse reports and confidence score.", "api_key",
                credential_fields=("api_key",), capabilities=("IP reputation", "abuse reports")),
    ProviderDef("alienvault_otx", "AlienVault OTX", "threat_intelligence",
                "Open Threat Exchange pulses for indicators.", "api_key",
                credential_fields=("api_key",), capabilities=("pulses", "passive DNS")),
    ProviderDef("greynoise", "GreyNoise", "threat_intelligence",
                "Internet noise and scanning classification for IPs.", "api_key",
                credential_fields=("api_key",), capabilities=("IP classification", "RIOT", "noise")),
    ProviderDef("misp", "MISP", "threat_intelligence",
                "Self-hosted MISP threat sharing platform.", "endpoint",
                credential_fields=("base_url", "api_key"), config_fields=("verify_tls",),
                capabilities=("events", "attributes", "attribute search")),
    ProviderDef("opencti", "OpenCTI", "threat_intelligence",
                "OpenCTI GraphQL threat intelligence platform.", "endpoint",
                credential_fields=("base_url", "api_key"), config_fields=("verify_tls",),
                capabilities=("indicators", "observables", "reports")),
    # Breach intelligence
    ProviderDef("haveibeenpwned", "Have I Been Pwned", "breach_intelligence",
                "HIBP breach intelligence API. Domain search requires a Pwned 1 or higher key.", "api_key",
                credential_fields=("api_key",), capabilities=("breached domain", "exposed identifiers", "data classes")),
    ProviderDef("dehashed", "DeHashed", "breach_intelligence",
                "DeHashed breach search API (licensed plan).", "api_key",
                credential_fields=("email", "api_key"), capabilities=("breach records", "email/domain search", "data classes")),
    ProviderDef("darkweb_id", "Dark Web ID", "breach_intelligence",
                "Dark Web ID breach feed. Requires provider-issued API endpoint and credentials.", "endpoint",
                credential_fields=("base_url", "api_key"), capabilities=("breach alerts", "domain monitoring")),
    # Repositories
    ProviderDef("github", "GitHub", "repositories",
                "Official GitHub REST API. Public endpoints work without a token at low rate limits; a token enables code search and higher limits.", "optional_token",
                optional_credential_fields=("token",), capabilities=("public repositories", "organization lookup", "code search with token")),
    ProviderDef("gitlab", "GitLab", "repositories",
                "Official GitLab REST API. Public project search works without a token.", "optional_token",
                optional_credential_fields=("token",), capabilities=("public projects",)),
    # AI
    ProviderDef("gemini", "Google Gemini", "ai",
                "Gemini API for the DWI Intelligence Agent. The key stays on the server.", "api_key",
                credential_fields=("api_key",), config_fields=("model",), capabilities=("function calling", "analysis", "report drafting"),
                env_fallbacks={"api_key": "GEMINI_API_KEY"}),
    # Dark web
    ProviderDef("darkweb_collector", "External Kali Collector", "dark_web",
                "Signed ingestion API for an externally operated Kali Linux collection worker. DWI never crawls Tor directly.", "endpoint",
                optional_credential_fields=("ingest_token",), capabilities=("signed webhook ingestion", "heartbeat", "health")),
]

PROVIDER_MAP = {p.provider: p for p in PROVIDERS}


def provider_env_value(provider: str, field_name: str) -> str | None:
    settings = get_settings()
    mapping = {
        ("gemini", "api_key"): "gemini_api_key",
        ("github", "token"): "github_token",
        ("gitlab", "token"): "gitlab_token",
        ("darkweb_collector", "ingest_token"): "darkweb_ingest_token",
    }
    attr = mapping.get((provider, field_name))
    if not attr:
        return None
    value = getattr(settings, attr, None)
    return value if value else None


def public_provider_fields(defn: ProviderDef) -> list[dict[str, Any]]:
    fields = []
    for name in defn.credential_fields:
        fields.append({"name": name, "required": True, "secret": "key" in name or "token" in name, "configured": False})
    for name in defn.optional_credential_fields:
        fields.append({"name": name, "required": False, "secret": "key" in name or "token" in name, "configured": False})
    return fields


def decrypt_credentials(integration: ApiIntegration | None) -> dict[str, str]:
    if not integration or not integration.credentials_encrypted:
        return {}
    raw = decrypt_secret(integration.credentials_encrypted)
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return {str(k): str(v) for k, v in data.items() if v not in (None, "")}
    except (json.JSONDecodeError, AttributeError):
        return {}


def effective_credentials(provider: str, integration: ApiIntegration | None) -> dict[str, str]:
    creds = decrypt_credentials(integration)
    defn = PROVIDER_MAP.get(provider)
    if defn:
        for name in (*defn.credential_fields, *defn.optional_credential_fields):
            if not creds.get(name):
                env_val = provider_env_value(provider, name)
                if env_val:
                    creds[name] = env_val
    return creds


def merge_credentials(provider: str, existing: dict[str, str], incoming: dict[str, Any] | None, clear: bool = False) -> dict[str, str]:
    if clear:
        return {}
    merged = dict(existing)
    defn = PROVIDER_MAP.get(provider)
    allowed = set()
    if defn:
        allowed = set(defn.credential_fields) | set(defn.optional_credential_fields)
    for key, value in (incoming or {}).items():
        if key not in allowed:
            continue
        if value is None or value == "":
            merged.pop(key, None)
        else:
            merged[key] = str(value).strip()
    return merged


def required_credentials_present(defn: ProviderDef, creds: dict[str, str]) -> bool:
    return all(bool(creds.get(field)) for field in defn.credential_fields)


async def get_integration(session: AsyncSession, provider: str) -> tuple[ApiIntegration | None, ProviderStatus | None]:
    integration = await session.get(ApiIntegration, provider)
    status = await session.get(ProviderStatus, provider)
    return integration, status


async def provider_public_dict(session: AsyncSession, defn: ProviderDef) -> dict[str, Any]:
    integration = await session.get(ApiIntegration, defn.provider)
    status = await session.get(ProviderStatus, defn.provider)
    creds = effective_credentials(defn.provider, integration)
    fields = public_provider_fields(defn)
    for f in fields:
        f["configured"] = bool(creds.get(f["name"]))
        f["source"] = "environment" if (not decrypt_credentials(integration).get(f["name"]) and creds.get(f["name"])) else ("saved" if creds.get(f["name"]) else None)
        if defn.env_fallbacks.get(f["name"]) and not creds.get(f["name"]):
            f["env_var"] = defn.env_fallbacks[f["name"]]
    config = dict((integration.config if integration else {}) or {})
    if defn.provider == "searxng" and not config.get("base_url") and get_settings().searxng_url:
        config["base_url"] = get_settings().searxng_url
    return {
        "provider": defn.provider,
        "display_name": defn.display_name,
        "category": defn.category,
        "category_label": CATEGORY_LABELS.get(defn.category, defn.category),
        "description": defn.description,
        "mode": defn.mode,
        "capabilities": list(defn.capabilities),
        "credential_fields": fields,
        "config_fields": list(defn.config_fields) + list(defn.optional_credential_fields),
        "config": config,
        "is_enabled": integration.is_enabled if integration else True,
        "status": status.status if status else "not_configured",
        "last_tested_at": status.last_tested_at.isoformat() if status and status.last_tested_at else None,
        "last_success_at": status.last_success_at.isoformat() if status and status.last_success_at else None,
        "last_error": status.last_error if status else None,
        "last_test_latency_ms": status.last_test_latency_ms if status else None,
        "rate_limit_remaining": status.rate_limit_remaining if status else None,
        "rate_limit_reset_at": status.rate_limit_reset_at.isoformat() if status and status.rate_limit_reset_at else None,
        "details": status.details if status and status.details else {},
        "has_credentials": bool(creds),
        "reachable_without_credentials": defn.mode in ("builtin", "binary", "optional_token"),
    }


async def mark_status(
    session: AsyncSession,
    provider: str,
    status: str,
    *,
    error: str | None = None,
    latency_ms: int | None = None,
    details: dict[str, Any] | None = None,
    rate_remaining: int | None = None,
    rate_reset: datetime | None = None,
    success: bool = False,
) -> ProviderStatus:
    now = datetime.now(timezone.utc)
    row = await session.get(ProviderStatus, provider)
    if row is None:
        row = ProviderStatus(provider=provider)
        session.add(row)
    row.status = status
    row.last_tested_at = now
    row.last_error = error
    row.last_test_latency_ms = latency_ms
    if success:
        row.last_success_at = now
    if details is not None:
        row.details = details
    if rate_remaining is not None:
        row.rate_limit_remaining = rate_remaining
    if rate_reset is not None:
        row.rate_limit_reset_at = rate_reset
    await session.flush()
    return row


async def _test_binary(defn: ProviderDef, config: dict[str, Any]) -> tuple[str, str | None, dict[str, Any]]:
    binary = str(config.get("binary_path") or defn.binary or defn.provider)
    path = shutil.which(binary)
    if not path:
        return "unavailable", f"{defn.display_name} binary is not installed on this server. Built-in collectors still run.", {"binary": binary}
    try:
        proc = await asyncio.create_subprocess_exec(
            path, "-version", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=6)
        except asyncio.TimeoutError:
            proc.kill()
            return "error", "Version check timed out.", {"binary": path}
        first = (out or err).decode("utf-8", "replace").strip().splitlines()
        return "connected", None, {"binary": path, "version": first[0][:200] if first else "unknown"}
    except Exception as exc:  # pragma: no cover - platform specific
        return "error", f"Could not execute binary: {exc}", {"binary": path}


async def test_provider_connection(
    provider: str, creds: dict[str, str], config: dict[str, Any]
) -> tuple[str, str | None, dict[str, Any], int]:
    defn = PROVIDER_MAP[provider]
    started = time.perf_counter()
    status = "error"
    error: str | None = None
    details: dict[str, Any] = {}
    settings = get_settings()

    try:
        if defn.mode == "binary":
            status, error, details = await _test_binary(defn, config)
        elif provider == "darkweb_collector":
            token = creds.get("ingest_token")
            if not token:
                status, error = "not_configured", "Set an ingestion signing token before connecting a worker."
            else:
                from ..db import app_session

                async with app_session(privileged=True) as s:
                    cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
                    workers = (
                        await s.execute(select(CollectionWorker).where(CollectionWorker.last_heartbeat_at >= cutoff))
                    ).scalars().all()
                if workers:
                    status = "connected"
                    details = {"workers": [w.worker_id for w in workers], "note": "Worker heartbeat is recent."}
                else:
                    status, error = "waiting_for_worker", "Signing token is set. No collection worker heartbeat received in the last 5 minutes."
        elif provider == "gemini":
            key = creds.get("api_key")
            if not key:
                status, error = "not_configured", "Gemini API key is not configured."
            else:
                model = str((config or {}).get("model") or settings.gemini_model).strip()
                # A real generateContent call checks the model name, quota and API access. A model list alone can pass while generation fails.
                body = {"contents": [{"role": "user", "parts": [{"text": "Reply with OK."}]}], "generation_config": {"max_output_tokens": 8}}
                async with httpx.AsyncClient(timeout=15) as client:
                    r = await client.post(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent", headers={"x-goog-api-key": key, "Content-Type": "application/json"}, json=body)
                try:
                    payload = r.json()
                except ValueError:
                    payload = {}
                if r.status_code == 200:
                    candidates = payload.get("candidates") or []
                    parts = ((candidates[0].get("content") or {}).get("parts") or []) if candidates else []
                    text = "".join(str(p.get("text") or "") for p in parts if p.get("text")).strip()
                    if text:
                        status, details = "connected", {"selected_model": model}
                    else:
                        finish = str(candidates[0].get("finishReason") or "unknown") if candidates else "no candidates"
                        status, error = "error", f"Gemini answered but returned no text (finish reason: {finish})."
                        details = {"selected_model": model}
                else:
                    message = str(((payload.get("error") or {}).get("message")) or "").strip()[:300]
                    status, error = "error", f"Gemini generateContent returned HTTP {r.status_code}" + (f": {message}" if message else ".")
                    details = {"selected_model": model}
        elif defn.mode in ("api_key", "endpoint", "optional_token"):
            test = await _test_specific_provider(provider, creds, config)
            status, error, details = test
        else:
            test = await _test_builtin_provider(provider, creds, config)
            status, error, details = test
    except httpx.TimeoutException:
        status, error = "error", "Connection test timed out."
    except httpx.HTTPError as exc:
        status, error = "error", f"Network error: {exc.__class__.__name__}"
    except Exception as exc:
        detail = str(exc).strip()[:200]
        status, error = "error", f"Connection test failed: {exc.__class__.__name__}" + (f": {detail}" if detail else "")

    elapsed = int((time.perf_counter() - started) * 1000)
    return status, error, details, elapsed


async def _test_builtin_provider(provider: str, creds: dict[str, str], config: dict[str, Any] | None = None) -> tuple[str, str | None, dict[str, Any]]:
    headers = {"User-Agent": USER_AGENT}
    if provider == "searxng":
        raw_base = str((config or {}).get("base_url") or get_settings().searxng_url or "").strip().rstrip("/")
        if not raw_base:
            return "not_configured", "SearXNG base URL is not configured. Set it in Settings > Integrations or DWI_SEARXNG_URL.", {}
        if not raw_base.startswith(("http://", "https://")):
            return "error", "SearXNG base URL must start with http:// or https://.", {}
        from .searxng import SearxngError, search as searxng_search

        try:
            result = await searxng_search(raw_base, "example.com", limit=1, timeout=12.0)
        except SearxngError as exc:
            return "error", str(exc), {"format": "unknown"}
        return "connected", None, {"format": result.get("format"), "note": "SearXNG search endpoint answered."}
    async with httpx.AsyncClient(timeout=12, follow_redirects=True, headers=headers) as client:
        if provider == "dns":
            r = await client.get("https://dns.google/resolve", params={"name": "example.com", "type": "A"})
            ok = r.status_code == 200 and r.json().get("Status") == 0
            return ("connected", None, {"resolver": "dns.google"}) if ok else ("error", f"DNS test returned HTTP {r.status_code}.")
        if provider == "rdap":
            r = await client.get("https://rdap.org/domain/example.com")
            return ("connected", None, {"endpoint": "rdap.org"}) if r.status_code == 200 else ("error", f"RDAP test returned HTTP {r.status_code}.")
        if provider == "crt":
            crt_problem = "crt.sh did not return usable data"
            try:
                r = await client.get("https://crt.sh/", params={"q": "example.com", "output": "json"})
                if r.status_code != 200:
                    crt_problem = f"crt.sh returned HTTP {r.status_code}"
                else:
                    try:
                        crt_data = r.json()
                    except ValueError:
                        crt_problem = "crt.sh returned non-JSON content"
                    else:
                        if isinstance(crt_data, list):
                            return "connected", None, {"primary": "crt.sh", "records": len(crt_data)}
                        crt_problem = "crt.sh returned an unexpected response"
            except httpx.TimeoutException:
                crt_problem = "crt.sh timed out"
            except httpx.HTTPError as exc:
                crt_problem = f"crt.sh network error: {exc.__class__.__name__}"
            r2 = await client.get(
                "https://api.certspotter.com/v1/issuances",
                params={"domain": "example.com", "include_subdomains": "true", "expand": "dns_names"},
                headers={"Accept": "application/json"},
            )
            if r2.status_code == 200:
                try:
                    cs_data = r2.json()
                except ValueError:
                    return "error", f"{crt_problem}; CertSpotter returned non-JSON content."
                if isinstance(cs_data, list):
                    return "connected", None, {"primary": "CertSpotter", "crt_sh": crt_problem, "records": len(cs_data)}
                return "error", f"{crt_problem}; CertSpotter returned an unexpected response."
            return "error", f"{crt_problem}; CertSpotter returned HTTP {r2.status_code}."
        if provider == "nvd":
            h = dict(headers)
            if creds.get("api_key"):
                h["apiKey"] = creds["api_key"]
            r = await client.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": "CVE-2021-44228"}, headers=h)
            return ("connected", None, {"api_key": bool(creds.get("api_key"))}) if r.status_code == 200 else ("error", f"NVD test returned HTTP {r.status_code}.")
        if provider == "cisa_kev":
            r = await client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
            if r.status_code == 200:
                return "connected", None, {"catalog_version": r.json().get("catalogVersion"), "count": r.json().get("count")}
            return "error", f"CISA KEV test returned HTTP {r.status_code}."
        if provider == "mitre_attack":
            r = await client.get("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json")
            return ("connected", None, {"collection": "enterprise-attack"}) if r.status_code == 200 else ("error", f"MITRE test returned HTTP {r.status_code}.")
        if provider == "cwe":
            r = await client.get("https://cwe-api.mitre.org/api/v1/cwe/weakness/79")
            return ("connected", None, {"api": "cwe-api.mitre.org"}) if r.status_code == 200 else ("error", f"CWE test returned HTTP {r.status_code}.")
        if provider == "capec":
            r = await client.get("https://capec.mitre.org/data/definitions/1.html")
            return ("connected", None, {"catalog": "CAPEC"}) if r.status_code == 200 else ("error", f"CAPEC test returned HTTP {r.status_code}.")
    return "error", "No connection test is defined for this provider."


async def _test_specific_provider(provider: str, creds: dict[str, str], config: dict[str, Any]) -> tuple[str, str | None, dict[str, Any]]:
    headers = {"User-Agent": USER_AGENT}
    verify = bool(config.get("verify_tls", True))
    async with httpx.AsyncClient(timeout=12, follow_redirects=False, headers=headers, verify=verify) as client:
        if provider == "github":
            h = dict(headers)
            if creds.get("token"):
                h["Authorization"] = f"Bearer {creds['token']}"
                h["Accept"] = "application/vnd.github+json"
            r = await client.get("https://api.github.com/rate_limit", headers=h)
            if r.status_code == 200:
                core = r.json().get("resources", {}).get("core", {})
                return "connected", None, {
                    "authenticated": bool(creds.get("token")),
                    "core_remaining": core.get("remaining"),
                    "note": "Unauthenticated public access has low rate limits." if not creds.get("token") else "Authenticated token accepted.",
                }
            return "error", f"GitHub returned HTTP {r.status_code}."
        if provider == "gitlab":
            h = dict(headers)
            if creds.get("token"):
                h["PRIVATE-TOKEN"] = creds["token"]
            r = await client.get("https://gitlab.com/api/v4/projects", params={"search": "gitlab", "per_page": 1}, headers=h)
            return ("connected", None, {"authenticated": bool(creds.get("token"))}) if r.status_code == 200 else ("error", f"GitLab returned HTTP {r.status_code}.")
        if provider == "virustotal":
            if not creds.get("api_key"):
                return "not_configured", "VirusTotal API key is not configured.", {}
            r = await client.get("https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8", headers={**headers, "x-apikey": creds["api_key"]})
            return ("connected", None, {"endpoint": "api/v3"}) if r.status_code == 200 else ("error", f"VirusTotal returned HTTP {r.status_code}.")
        if provider == "abuseipdb":
            if not creds.get("api_key"):
                return "not_configured", "AbuseIPDB API key is not configured.", {}
            r = await client.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": "8.8.8.8", "maxAgeInDays": 30}, headers={**headers, "Key": creds["api_key"], "Accept": "application/json"})
            return ("connected", None, {"endpoint": "api/v2"}) if r.status_code == 200 else ("error", f"AbuseIPDB returned HTTP {r.status_code}.")
        if provider == "alienvault_otx":
            if not creds.get("api_key"):
                return "not_configured", "AlienVault OTX API key is not configured.", {}
            r = await client.get("https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general", headers={**headers, "X-OTX-API-KEY": creds["api_key"]})
            return ("connected", None, {"endpoint": "api/v1"}) if r.status_code == 200 else ("error", f"OTX returned HTTP {r.status_code}.")
        if provider == "greynoise":
            if not creds.get("api_key"):
                return "not_configured", "GreyNoise API key is not configured.", {}
            r = await client.get("https://api.greynoise.io/v3/community/8.8.8.8", headers={**headers, "key": creds["api_key"]})
            return ("connected", None, {"endpoint": "v3/community"}) if r.status_code in (200, 404) else ("error", f"GreyNoise returned HTTP {r.status_code}.")
        if provider == "misp":
            base = creds.get("base_url", "").rstrip("/")
            if not base or not creds.get("api_key"):
                return "not_configured", "MISP base URL and API key are required.", {}
            if not base.startswith(("https://", "http://")):
                return "error", "MISP base URL must start with https:// or http://.", {}
            r = await client.get(base + "/servers/getVersion.json", headers={**headers, "Authorization": creds["api_key"], "Accept": "application/json"})
            if r.status_code == 200:
                return "connected", None, {"base_url": base, "version": (r.json() or {}).get("version")}
            return "error", f"MISP returned HTTP {r.status_code}."
        if provider == "opencti":
            base = creds.get("base_url", "").rstrip("/")
            if not base or not creds.get("api_key"):
                return "not_configured", "OpenCTI base URL and API key are required.", {}
            r = await client.post(base + "/graphql", json={"query": "{ about { version } }"}, headers={**headers, "Authorization": f"Bearer {creds['api_key']}"})
            if r.status_code == 200 and "errors" not in r.json():
                return "connected", None, {"base_url": base, "about": (r.json().get("data") or {}).get("about")}
            return "error", f"OpenCTI returned HTTP {r.status_code} or a GraphQL error."
        if provider == "haveibeenpwned":
            if not creds.get("api_key"):
                return "not_configured", "HIBP API key is not configured.", {}
            r = await client.get("https://haveibeenpwned.com/api/v3/breacheddomain/example.com", headers={**headers, "hibp-api-key": creds["api_key"]})
            if r.status_code in (200, 404):
                return "connected", None, {"plan": "domain search available"}
            if r.status_code == 401:
                return "error", "HIBP rejected the API key (HTTP 401).", {}
            if r.status_code == 403:
                return "error", "The HIBP key does not include domain search (Pwned 1 plan or higher required).", {}
            return "error", f"HIBP returned HTTP {r.status_code}.", {}
        if provider == "dehashed":
            if not creds.get("api_key") or not creds.get("email"):
                return "not_configured", "DeHashed email and API key are required.", {}
            r = await client.get("https://api.dehashed.com/search", params={"query": "domain:example.com", "size": 1}, headers=headers, auth=(creds["email"], creds["api_key"]))
            return ("connected", None, {"endpoint": "api.dehashed.com"}) if r.status_code == 200 else ("error", f"DeHashed returned HTTP {r.status_code}.")
        if provider == "darkweb_id":
            base = creds.get("base_url", "").rstrip("/")
            if not base or not creds.get("api_key"):
                return "not_configured", "Dark Web ID requires a provider-issued base URL and API key.", {}
            if not base.startswith("https://"):
                return "error", "Dark Web ID base URL must use https://.", {}
            r = await client.get(base, headers={**headers, "X-API-Key": creds["api_key"]})
            return ("connected", None, {"base_url": base}) if r.status_code < 400 else ("error", f"Dark Web ID endpoint returned HTTP {r.status_code}.")
    return "error", "No connection test is defined for this provider.", {}


async def test_and_record(session: AsyncSession, provider: str) -> ProviderStatus:
    defn = PROVIDER_MAP[provider]
    integration = await session.get(ApiIntegration, provider)
    creds = effective_credentials(provider, integration)
    config = (integration.config if integration else {}) or {}
    if integration and not integration.is_enabled:
        row = await mark_status(session, provider, "disabled", error="Provider is disabled.", details={"note": "Enable the provider to test it."})
        return row
    if defn.mode in ("api_key", "endpoint") and not required_credentials_present(defn, creds):
        missing = [f for f in defn.credential_fields if not creds.get(f)]
        row = await mark_status(session, provider, "not_configured", error="Missing credentials: " + ", ".join(missing), details={"missing_credentials": missing})
        if defn.category == "breach_intelligence":
            await _sync_breach_status(session, provider, row)
        return row
    status, error, details, elapsed = await test_provider_connection(provider, creds, config)
    row = await mark_status(session, provider, status, error=error, latency_ms=elapsed, details=details, success=(status == "connected"))
    if defn.category == "breach_intelligence":
        await _sync_breach_status(session, provider, row)
    return row


async def _sync_breach_status(session: AsyncSession, provider: str, row: ProviderStatus) -> None:
    bp = await session.get(BreachProviderStatus, provider)
    if bp is None:
        bp = BreachProviderStatus(provider=provider)
        session.add(bp)
    bp.status = row.status
    bp.last_tested_at = row.last_tested_at
    if row.status == "connected":
        bp.last_success_at = row.last_success_at
    bp.last_error = row.last_error
    bs = (await session.execute(select(BreachSource).where(BreachSource.provider == provider))).scalar_one_or_none()
    if bs:
        bs.status = row.status
        bs.last_error = row.last_error


async def run_builtin_checks(session: AsyncSession) -> None:
    """Run real connectivity checks for no-key built-in providers at startup."""
    for defn in PROVIDERS:
        if defn.mode == "builtin":
            integration = await session.get(ApiIntegration, defn.provider)
            if integration is None or integration.is_enabled:
                try:
                    await test_and_record(session, defn.provider)
                except Exception:
                    pass
        elif defn.mode in ("optional_token",):
            try:
                await test_and_record(session, defn.provider)
            except Exception:
                pass
