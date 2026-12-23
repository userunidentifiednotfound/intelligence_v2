from __future__ import annotations

import asyncio
import base64
import ipaddress
import re
import uuid
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..models import ApiIntegration, IndicatorEnrichment, ProviderStatus, ThreatIndicator
from .domain import DomainValidationError, normalize_domain
from .http_safe import USER_AGENT
from .providers import PROVIDER_MAP, effective_credentials

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


class IndicatorError(ValueError):
    pass


def validate_indicator(indicator_type: str, value: str) -> tuple[str, str]:
    itype = (indicator_type or "").strip().lower()
    raw = (value or "").strip()
    if not raw or len(raw) > 2048:
        raise IndicatorError("Enter an indicator value (maximum 2048 characters).")
    if itype == "ip":
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            raise IndicatorError("The value is not a valid IPv4 or IPv6 address.")
        return "ip", str(ip)
    if itype == "domain":
        try:
            return "domain", normalize_domain(raw)
        except DomainValidationError as exc:
            raise IndicatorError(str(exc))
    if itype == "url":
        try:
            p = urlsplit(raw)
        except ValueError:
            raise IndicatorError("The URL is not valid.")
        if p.scheme not in ("http", "https") or not p.hostname:
            raise IndicatorError("The URL must start with http:// or https:// and include a host.")
        if p.username or p.password:
            raise IndicatorError("URLs with embedded credentials are not accepted.")
        return "url", raw
    if itype in ("md5", "sha1", "sha256", "hash"):
        clean = raw.lower()
        if not HEX_RE.match(clean) or len(clean) not in (32, 40, 64):
            raise IndicatorError("A file hash must be hexadecimal MD5 (32), SHA-1 (40) or SHA-256 (64) characters.")
        if itype == "hash":
            itype = {32: "md5", 40: "sha1", 64: "sha256"}[len(clean)]
        elif {"md5": 32, "sha1": 40, "sha256": 64}[itype] != len(clean):
            raise IndicatorError(f"The {itype.upper()} hash has the wrong length.")
        return itype, clean
    if itype == "email":
        clean = raw.lower()
        if not EMAIL_RE.match(clean):
            raise IndicatorError("The email identifier is not valid.")
        return "email", clean
    if itype == "cve":
        clean = raw.upper()
        if not CVE_RE.match(clean):
            raise IndicatorError("A CVE identifier looks like CVE-2024-12345.")
        return "cve", clean
    if itype in ("certificate_fingerprint", "cert_fingerprint"):
        clean = raw.lower().replace(":", "").replace(" ", "")
        if not HEX_RE.match(clean) or len(clean) not in (40, 64):
            raise IndicatorError("A certificate fingerprint must be a SHA-1 (40) or SHA-256 (64) hexadecimal string.")
        return "certificate_fingerprint", clean
    raise IndicatorError("Indicator type must be one of: ip, domain, url, hash, email, cve, certificate_fingerprint.")


def _vt_path(itype: str, value: str) -> str | None:
    if itype == "ip":
        return f"/ip_addresses/{value}"
    if itype == "domain":
        return f"/domains/{value}"
    if itype == "url":
        url_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").strip("=")
        return f"/urls/{url_id}"
    if itype in ("md5", "sha1", "sha256"):
        return f"/files/{value}"
    return None


def _nested(d: Any, *keys, default=None):
    cur = d
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


async def _call(client: httpx.AsyncClient, method: str, url: str, **kwargs) -> tuple[int, Any, str | None]:
    try:
        r = await client.request(method, url, **kwargs)
        try:
            body = r.json()
        except ValueError:
            body = None
        return r.status_code, body, None
    except httpx.TimeoutException:
        return 0, None, "Request timed out."
    except httpx.HTTPError as exc:
        return 0, None, f"Network error: {exc.__class__.__name__}"


async def _virustotal(client: httpx.AsyncClient, itype: str, value: str, creds: dict[str, str]) -> dict[str, Any]:
    path = _vt_path(itype, value)
    if not path:
        return {"status": "unsupported", "result": {}, "summary": "VirusTotal does not support this indicator type.", "error": None}
    if not creds.get("api_key"):
        return {"status": "not_configured", "result": {}, "summary": "VirusTotal API key is not configured.", "error": "Missing credentials."}
    code, body, err = await _call(client, "GET", "https://www.virustotal.com/api/v3" + path, headers={"x-apikey": creds["api_key"], "Accept": "application/json"})
    if err:
        return {"status": "error", "result": {}, "summary": "VirusTotal request failed.", "error": err}
    if code == 404:
        return {"status": "not_found", "result": {}, "summary": "VirusTotal has no record for this indicator.", "error": None}
    if code == 429:
        return {"status": "rate_limited", "result": {}, "summary": "VirusTotal rate limit reached.", "error": "HTTP 429"}
    if code in (401, 403):
        return {"status": "auth_error", "result": {}, "summary": "VirusTotal rejected the API key.", "error": f"HTTP {code}"}
    if code != 200 or not isinstance(body, dict):
        return {"status": "error", "result": {}, "summary": f"VirusTotal returned HTTP {code}.", "error": f"HTTP {code}"}
    attr = _nested(body, "data", "attributes", default={}) or {}
    stats = attr.get("last_analysis_stats") or {}
    subset = {
        "last_analysis_stats": stats, "reputation": attr.get("reputation"), "categories": attr.get("categories"),
        "country": attr.get("country"), "as_owner": attr.get("as_owner"), "network": attr.get("network"),
        "last_analysis_date": attr.get("last_analysis_date"), "last_modification_date": attr.get("last_modification_date"),
        "total_votes": attr.get("total_votes"), "meaningful_name": attr.get("meaningful_name"), "type_description": attr.get("type_description"),
    }
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    total = sum(int(v or 0) for v in stats.values()) if stats else 0
    return {
        "status": "ok", "result": subset,
        "summary": f"{malicious} malicious and {suspicious} suspicious detection(s) out of {total} engines; reputation {attr.get('reputation')}.",
        "error": None,
        "risk_signal": min(100.0, (malicious + 0.5 * suspicious) / max(1, total) * 100.0) if total else None,
    }


async def _abuseipdb(client: httpx.AsyncClient, itype: str, value: str, creds: dict[str, str]) -> dict[str, Any]:
    if itype != "ip":
        return {"status": "unsupported", "result": {}, "summary": "AbuseIPDB only supports IP addresses.", "error": None}
    if not creds.get("api_key"):
        return {"status": "not_configured", "result": {}, "summary": "AbuseIPDB API key is not configured.", "error": "Missing credentials."}
    code, body, err = await _call(client, "GET", "https://api.abuseipdb.com/api/v2/check", params={"ipAddress": value, "maxAgeInDays": 90}, headers={"Key": creds["api_key"], "Accept": "application/json"})
    if err:
        return {"status": "error", "result": {}, "summary": "AbuseIPDB request failed.", "error": err}
    if code == 429:
        return {"status": "rate_limited", "result": {}, "summary": "AbuseIPDB rate limit reached.", "error": "HTTP 429"}
    if code in (401, 403):
        return {"status": "auth_error", "result": {}, "summary": "AbuseIPDB rejected the API key.", "error": f"HTTP {code}"}
    if code != 200 or not isinstance(body, dict):
        return {"status": "error", "result": {}, "summary": f"AbuseIPDB returned HTTP {code}.", "error": f"HTTP {code}"}
    data = body.get("data") or {}
    subset = {k: data.get(k) for k in ("abuseConfidenceScore", "totalReports", "numDistinctUsers", "lastReportedAt", "countryCode", "isp", "domain", "usageType", "isTor", "isPublic", "ipVersion")}
    score = float(data.get("abuseConfidenceScore") or 0)
    return {"status": "ok", "result": subset, "summary": f"Abuse confidence score {int(score)}% from {data.get('totalReports', 0)} report(s); ISP {data.get('isp') or 'unknown'}.", "error": None, "risk_signal": score}


async def _otx(client: httpx.AsyncClient, itype: str, value: str, creds: dict[str, str]) -> dict[str, Any]:
    if not creds.get("api_key"):
        return {"status": "not_configured", "result": {}, "summary": "AlienVault OTX API key is not configured.", "error": "Missing credentials."}
    section = {"ip": f"IPv4/{value}/general", "domain": f"domain/{value}/general", "url": None, "cve": f"cve/{value}/general"}.get(itype)
    if itype in ("md5", "sha1", "sha256"):
        section = f"file/{value}/general"
    if not section:
        if itype == "url":
            return {"status": "unsupported", "result": {}, "summary": "OTX URL enrichment uses a different lookup shape and is not enabled for this indicator type.", "error": None}
        return {"status": "unsupported", "result": {}, "summary": "OTX does not support this indicator type in DWI.", "error": None}
    code, body, err = await _call(client, "GET", f"https://otx.alienvault.com/api/v1/indicators/{section}", headers={"X-OTX-API-KEY": creds["api_key"], "Accept": "application/json"})
    if err:
        return {"status": "error", "result": {}, "summary": "OTX request failed.", "error": err}
    if code == 429:
        return {"status": "rate_limited", "result": {}, "summary": "OTX rate limit reached.", "error": "HTTP 429"}
    if code in (401, 403):
        return {"status": "auth_error", "result": {}, "summary": "OTX rejected the API key.", "error": f"HTTP {code}"}
    if code == 404:
        return {"status": "not_found", "result": {}, "summary": "OTX has no record for this indicator.", "error": None}
    if code != 200 or not isinstance(body, dict):
        return {"status": "error", "result": {}, "summary": f"OTX returned HTTP {code}.", "error": f"HTTP {code}"}
    pulse_info = body.get("pulse_info") or {}
    pulses = [{k: p.get(k) for k in ("id", "name", "modified", "created", "tags", "adversary", "malware_families", "attack_ids")} for p in (pulse_info.get("pulses") or [])[:10]]
    subset = {"pulse_count": pulse_info.get("count"), "pulses": pulses, "reputation": body.get("reputation"), "validation": body.get("validation"), "analysis": body.get("analysis") if isinstance(body.get("analysis"), dict) else None}
    count = int(pulse_info.get("count") or 0)
    return {"status": "ok", "result": subset, "summary": f"Listed in {count} OTX pulse(s).", "error": None, "risk_signal": min(100.0, count * 10.0)}


async def _greynoise(client: httpx.AsyncClient, itype: str, value: str, creds: dict[str, str]) -> dict[str, Any]:
    if itype != "ip":
        return {"status": "unsupported", "result": {}, "summary": "GreyNoise only supports IP addresses.", "error": None}
    if not creds.get("api_key"):
        return {"status": "not_configured", "result": {}, "summary": "GreyNoise API key is not configured.", "error": "Missing credentials."}
    code, body, err = await _call(client, "GET", f"https://api.greynoise.io/v3/community/{value}", headers={"key": creds["api_key"], "Accept": "application/json"})
    if err:
        return {"status": "error", "result": {}, "summary": "GreyNoise request failed.", "error": err}
    if code == 404:
        return {"status": "not_found", "result": {}, "summary": "GreyNoise has no observation for this IP in the last 90 days.", "error": None}
    if code == 429:
        return {"status": "rate_limited", "result": {}, "summary": "GreyNoise rate limit reached.", "error": "HTTP 429"}
    if code in (401, 403):
        return {"status": "auth_error", "result": {}, "summary": "GreyNoise rejected the API key.", "error": f"HTTP {code}"}
    if code != 200 or not isinstance(body, dict):
        return {"status": "error", "result": {}, "summary": f"GreyNoise returned HTTP {code}.", "error": f"HTTP {code}"}
    subset = {k: body.get(k) for k in ("ip", "noise", "riot", "classification", "name", "link", "last_seen", "message")}
    risk = 70.0 if subset.get("classification") == "malicious" else 25.0 if subset.get("noise") else 5.0 if subset.get("riot") else None
    return {"status": "ok", "result": subset, "summary": f"Classification: {subset.get('classification') or 'unknown'}; noise: {subset.get('noise')}; RIOT: {subset.get('riot')}; name: {subset.get('name') or 'n/a'}.", "error": None, "risk_signal": risk}


async def _nvd(client: httpx.AsyncClient, itype: str, value: str, creds: dict[str, str]) -> dict[str, Any]:
    if itype != "cve":
        return {"status": "unsupported", "result": {}, "summary": "NVD enrichment applies to CVE indicators only.", "error": None}
    headers = {"Accept": "application/json"}
    if creds.get("api_key"):
        headers["apiKey"] = creds["api_key"]
    code, body, err = await _call(client, "GET", "https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": value}, headers=headers)
    if err:
        return {"status": "error", "result": {}, "summary": "NVD request failed.", "error": err}
    if code == 429:
        return {"status": "rate_limited", "result": {}, "summary": "NVD rate limit reached.", "error": "HTTP 429"}
    if code != 200 or not isinstance(body, dict):
        return {"status": "error", "result": {}, "summary": f"NVD returned HTTP {code}.", "error": f"HTTP {code}"}
    vulns = body.get("vulnerabilities") or []
    if not vulns:
        return {"status": "not_found", "result": {}, "summary": "NVD has no record for this CVE identifier.", "error": None}
    cve = vulns[0].get("cve") or {}
    desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    metrics = cve.get("metrics") or {}
    cvss = None
    sev = None
    vector = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            primary = next((m for m in arr if m.get("type") == "Primary"), arr[0])
            cvss = (primary.get("cvssData") or {}).get("baseScore")
            vector = (primary.get("cvssData") or {}).get("vectorString")
            sev = (primary.get("cvssData") or {}).get("baseSeverity") or primary.get("baseSeverity")
            break
    cwe = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            if d.get("value") and d["value"] not in cwe:
                cwe.append(d["value"])
    subset = {"cve_id": cve.get("id"), "status": cve.get("vulnStatus"), "published": cve.get("published"), "last_modified": cve.get("lastModified"), "description": desc, "cvss": cvss, "severity": sev, "vector": vector, "cwe": cwe[:10], "nvd_url": f"https://nvd.nist.gov/vuln/detail/{value}"}
    return {"status": "ok", "result": subset, "summary": f"{value}: {str(sev or 'unrated')} severity, CVSS {cvss if cvss is not None else 'n/a'}. {desc[:240]}", "error": None, "risk_signal": float(cvss) * 10 if cvss is not None else None}


ENRICHERS = {
    "virustotal": ("_virustotal", _virustotal, {"ip", "domain", "url", "md5", "sha1", "sha256"}),
    "abuseipdb": ("_abuseipdb", _abuseipdb, {"ip"}),
    "alienvault_otx": ("_otx", _otx, {"ip", "domain", "md5", "sha1", "sha256", "cve"}),
    "greynoise": ("_greynoise", _greynoise, {"ip"}),
    "nvd": ("_nvd", _nvd, {"cve"}),
}


async def load_provider_context(session, provider: str) -> tuple[bool, dict[str, str], str]:
    integration = await session.get(ApiIntegration, provider)
    creds = effective_credentials(provider, integration)
    enabled = bool(integration.is_enabled) if integration else True
    status = await session.get(ProviderStatus, provider)
    return enabled, creds, status.status if status else "not_configured"


async def enrich_indicator(session, indicator: ThreatIndicator, providers: list[str] | None = None) -> list[IndicatorEnrichment]:
    applicable = [p for p, (_, _, types) in ENRICHERS.items() if indicator.type in types]
    if providers:
        applicable = [p for p in applicable if p in providers]
    ctx_map = {p: await load_provider_context(session, p) for p in applicable}
    async with httpx.AsyncClient(timeout=15, headers={"User-Agent": USER_AGENT}, follow_redirects=True) as client:
        async def run_one(p: str) -> dict[str, Any]:
            enabled, creds, _status = ctx_map[p]
            if not enabled:
                return {"status": "not_configured", "result": {}, "summary": f"{PROVIDER_MAP[p].display_name} is disabled.", "error": "Provider is disabled."}
            try:
                return await ENRICHERS[p][1](client, indicator.type, indicator.value, creds)
            except Exception as exc:
                return {"status": "error", "result": {}, "summary": f"{PROVIDER_MAP[p].display_name} enrichment failed.", "error": exc.__class__.__name__}

        outputs = await asyncio.gather(*(run_one(p) for p in applicable))
    rows_out: list[IndicatorEnrichment] = []
    risk_signals: list[float] = []
    for p, out in zip(applicable, outputs):
        row = IndicatorEnrichment(
            tenant_id=indicator.tenant_id, indicator_id=indicator.id, provider=p, status=out["status"],
            result={k: v for k, v in out.get("result", {}).items() if k != "raw"}, summary=(out.get("summary") or "")[:1000],
            error=(out.get("error") or None),
        )
        session.add(row)
        rows_out.append(row)
        if out.get("risk_signal") is not None:
            risk_signals.append(float(out["risk_signal"]))
    if risk_signals:
        indicator.risk_score = round(max(risk_signals), 1)
    await session.flush()
    return rows_out
