from __future__ import annotations

import asyncio
import time
from collections import deque
from datetime import datetime
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ...config import get_settings
from ...models import ApiIntegration, CveRecord, Technology, TechnologyCveMatch
from ..evidence import save_evidence
from ..http_safe import USER_AGENT
from ..providers import effective_credentials
from .base import CollectorContext, CollectorResult, NotConfigured, add_finding, add_timeline, now, upsert

_kev_cache: dict[str, Any] = {"fetched_at": 0.0, "items": {}, "error": None, "count": 0}
_kev_lock = asyncio.Lock()
_nvd_window: deque[float] = deque()
_nvd_lock = asyncio.Lock()
MAX_UNIQUE_CPES = 6
MAX_RESULTS_PER_CPE = 100


async def _kev_items(client: httpx.AsyncClient, force: bool = False) -> tuple[dict[str, dict[str, Any]], str | None]:
    async with _kev_lock:
        if not force and _kev_cache["items"] and time.time() - _kev_cache["fetched_at"] < 6 * 3600:
            return _kev_cache["items"], _kev_cache["error"]
        try:
            r = await client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
            if r.status_code != 200:
                _kev_cache["error"] = f"CISA KEV returned HTTP {r.status_code}."
                return _kev_cache["items"], _kev_cache["error"]
            data = r.json()
            items = {}
            for v in data.get("vulnerabilities", []):
                if v.get("cveID"):
                    items[v["cveID"]] = {
                        "dateAdded": v.get("dateAdded"),
                        "dueDate": v.get("dueDate"),
                        "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
                        "vendorProject": v.get("vendorProject"),
                        "product": v.get("product"),
                        "name": v.get("vulnerabilityName"),
                        "requiredAction": v.get("requiredAction"),
                    }
            _kev_cache.update({"fetched_at": time.time(), "items": items, "error": None, "count": data.get("count", len(items))})
            return items, None
        except (httpx.HTTPError, ValueError) as exc:
            _kev_cache["error"] = f"CISA KEV lookup failed: {exc.__class__.__name__}"
            return _kev_cache["items"], _kev_cache["error"]


async def _nvd_wait(has_key: bool) -> None:
    limit = 50 if has_key else 5
    window = 30.0
    async with _nvd_lock:
        while True:
            now_t = time.monotonic()
            while _nvd_window and now_t - _nvd_window[0] >= window:
                _nvd_window.popleft()
            if len(_nvd_window) < limit:
                _nvd_window.append(now_t)
                return
            await asyncio.sleep(max(0.2, window - (now_t - _nvd_window[0]) + 0.2))


def _cvss(vuln: dict[str, Any]) -> tuple[float | None, str | None, str]:
    metrics = vuln.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if not arr:
            continue
        primary = next((m for m in arr if m.get("type") == "Primary"), arr[0])
        data = primary.get("cvssData") or {}
        score = data.get("baseScore")
        vector = data.get("vectorString")
        sev = data.get("baseSeverity") or primary.get("baseSeverity")
        if score is not None:
            score = float(score)
            if not sev:
                sev = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
            return score, vector, str(sev).lower()
    return None, None, "unknown"


def _cwe(vuln: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for w in vuln.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = d.get("value")
            if val and val.startswith("CWE-") and val not in out:
                out.append(val)
    return out[:20]


def _description(vuln: dict[str, Any]) -> str:
    for d in vuln.get("descriptions") or []:
        if d.get("lang") == "en":
            return str(d.get("value") or "")
    return ""


def _exploit_signal(vuln: dict[str, Any], kev: bool) -> bool | None:
    if kev:
        return True
    for ref in vuln.get("references") or []:
        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        if "exploit" in tags or "weaponized" in tags:
            return True
    return None


def _risk(cvss: float | None, kev: bool, exploit: bool | None, ransomware: bool) -> float:
    base = (cvss or 0.0) * 8.0
    if kev:
        base += 15
    if ransomware:
        base += 5
    if exploit and not kev:
        base += 4
    return round(min(99.0, base), 1)


def _severity(cvss: float | None, kev: bool) -> str:
    if kev or (cvss is not None and cvss >= 9):
        return "critical"
    if cvss is None:
        return "medium"
    if cvss >= 7:
        return "high"
    if cvss >= 4:
        return "medium"
    return "low"


async def run(ctx: CollectorContext) -> CollectorResult:
    techs = (await ctx.session.execute(select(Technology).where(Technology.company_id == ctx.company_id))).scalars().all()
    if not techs:
        if ctx.scope_mode != "active":
            raise NotConfigured("Vulnerability correlation needs technology observations from authorized web probing.", meta={"reason": "not_authorized"})
        await add_finding(
            ctx,
            collector="vulnerabilities",
            category="vulnerability",
            title="No technologies were available for CVE correlation",
            description="Technology detection did not produce observations, so no CVE correlation was attempted. No vulnerability status is implied.",
            severity="info",
            confidence=0.7,
            asset=ctx.domain,
            source="DWI vulnerability correlation",
            discovery_method="version-aware CPE matching",
        )
        return CollectorResult(records=0, source_meta={"cpes_queried": 0, "cves_matched": 0, "note": "No technologies available."})

    versioned = [t for t in techs if t.cpe and t.version]
    skipped_unversioned = len(techs) - len(versioned)
    if not versioned:
        await add_finding(
            ctx,
            collector="vulnerabilities",
            category="vulnerability",
            title="No versioned technology with a CPE mapping was observed",
            description=f"DWI fingerprinted {len(techs)} technology observation(s), but none had both an observed version and a verified CPE mapping. No CVE was correlated because version-aware matching is required.",
            severity="info",
            confidence=0.8,
            asset=ctx.domain,
            source="DWI vulnerability correlation",
            discovery_method="version-aware CPE matching",
        )
        return CollectorResult(records=0, source_meta={"cpes_queried": 0, "cves_matched": 0, "skipped_without_version_or_cpe": skipped_unversioned})

    # Group technologies by exact CPE.
    groups: dict[str, list[Technology]] = {}
    for t in versioned:
        groups.setdefault(t.cpe, []).append(t)
    ordered_groups = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    selected = ordered_groups[:MAX_UNIQUE_CPES]
    truncated = len(ordered_groups) > len(selected)

    settings = get_settings()
    nvd_integration = await ctx.session.get(ApiIntegration, "nvd")
    nvd_creds = effective_credentials("nvd", nvd_integration)
    api_key = nvd_creds.get("api_key")
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if api_key:
        headers["apiKey"] = api_key

    errors: list[str] = []
    cves_fetched: dict[str, dict[str, Any]] = {}
    nvd_raw: list[dict[str, Any]] = []
    observed = now()
    matches_saved = 0
    unique_cves: set[str] = set()
    kev_count = 0
    async with httpx.AsyncClient(timeout=30, headers=headers) as client:
        kev_items, kev_err = await _kev_items(client)
        if kev_err:
            errors.append(kev_err)
        for cpe, group_techs in selected:
            await _nvd_wait(bool(api_key))
            try:
                r = await client.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={"cpeName": cpe, "resultsPerPage": 50},
                )
                if r.status_code == 403:
                    errors.append("NVD API refused the request (HTTP 403); check the NVD API key or rate limit.")
                    break
                if r.status_code == 429:
                    errors.append("NVD API rate limit reached (HTTP 429).")
                    await asyncio.sleep(6)
                    await _nvd_wait(bool(api_key))
                    r = await client.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cpeName": cpe, "resultsPerPage": 50})
                if r.status_code != 200:
                    errors.append(f"NVD query for {cpe} returned HTTP {r.status_code}.")
                    continue
                payload = r.json()
                total = int(payload.get("totalResults", 0) or 0)
                vulns = payload.get("vulnerabilities", []) or []
                # Fetch a second page when there are more than 50 results, capped at MAX_RESULTS_PER_CPE.
                if total > 50 and len(vulns) < MAX_RESULTS_PER_CPE:
                    start = len(vulns)
                    await _nvd_wait(bool(api_key))
                    r2 = await client.get(
                        "https://services.nvd.nist.gov/rest/json/cves/2.0",
                        params={"cpeName": cpe, "resultsPerPage": min(50, MAX_RESULTS_PER_CPE - start), "startIndex": start},
                    )
                    if r2.status_code == 200:
                        vulns += r2.json().get("vulnerabilities", []) or []
                nvd_raw.append({"cpe": cpe, "total": total, "fetched": len(vulns)})
                for item in vulns[:MAX_RESULTS_PER_CPE]:
                    cve = item.get("cve") or {}
                    cve_id = cve.get("id")
                    if not cve_id or cve.get("vulnStatus") == "Rejected":
                        continue
                    cves_fetched[cve_id] = cve
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"NVD query for {cpe} failed: {exc.__class__.__name__}")

    if not cves_fetched:
        if errors:
            raise CollectorError("No CVE data could be retrieved from NVD. " + " | ".join(errors[:3]))
        await add_finding(
            ctx,
            collector="vulnerabilities",
            category="vulnerability",
            title="NVD returned no CVEs for the observed product versions",
            description=f"NVD was queried for {len(selected)} exact CPE(s). No matching CVEs were returned. This does not prove the software has no vulnerabilities.",
            severity="info",
            confidence=0.8,
            asset=ctx.domain,
            source="NVD CVE API 2.0",
            discovery_method="version-aware CPE matching (cpeName)",
        )
        return CollectorResult(records=0, source_meta={"cpes_queried": len(selected), "cves_matched": 0, "truncated": truncated, "errors": errors})

    # Persist NVD cache and match against each technology in the group.
    processed_keys: set[tuple[str, str, str, str]] = set()
    for cve_id, cve in cves_fetched.items():
        stmt = pg_insert(CveRecord).values(
            cve_id=cve_id,
            data=cve,
            published=datetime.fromisoformat(cve["published"].replace("Z", "+00:00")) if cve.get("published") else None,
            last_modified=datetime.fromisoformat(cve["lastModified"].replace("Z", "+00:00")) if cve.get("lastModified") else None,
            fetched_at=observed,
        )
        stmt = stmt.on_conflict_do_update(index_elements=["cve_id"], set_={"data": stmt.excluded.data, "last_modified": stmt.excluded.last_modified, "fetched_at": stmt.excluded.fetched_at})
        await ctx.session.execute(stmt)

    group_lookup = {cpe: group_techs for cpe, group_techs in selected}
    finding_cache: dict[str, dict[str, Any]] = {}
    for cve_id in sorted(cves_fetched.keys()):
        cve = cves_fetched[cve_id]
        cvss, vector, _ = _cvss(cve)
        kev_meta = kev_items.get(cve_id)
        kev = bool(kev_meta)
        cwe = _cwe(cve)
        desc = _description(cve)
        exploit = _exploit_signal(cve, kev)
        sev = _severity(cvss, kev)
        # Find which queried groups actually produced this CVE.
        for cpe, group_techs in selected:
            # Verify the CVE's configuration actually references this CPE product/vendor/version family.
            cpe_parts = cpe.split(":")
            vendor, product, version = cpe_parts[3], cpe_parts[4], cpe_parts[5]
            # NVD returns this CVE for the cpeName query; record per technology in that group.
            # Confirm configuration mentions at least the same vendor and product.
            conf_text = str(cve.get("configurations") or "").lower()
            if vendor.lower() not in conf_text or product.replace("\\", "").lower() not in conf_text:
                # Keep match only when there are no configurations to inspect; otherwise require product evidence.
                if cve.get("configurations"):
                    continue
            for tech in group_techs:
                key = (tech.hostname, cve_id, tech.name, tech.version or "")
                if key in processed_keys:
                    continue
                processed_keys.add(key)
                base_risk = _risk(cvss, kev, exploit, bool(kev_meta and kev_meta.get("ransomware")))
                await upsert(
                    ctx.session,
                    TechnologyCveMatch,
                    {
                        "tenant_id": ctx.tenant_id,
                        "company_id": ctx.company_id,
                        "investigation_id": ctx.investigation_id,
                        "technology_id": tech.id,
                        "hostname": tech.hostname,
                        "cve_id": cve_id,
                        "product": tech.name,
                        "version": tech.version or "",
                        "cpe": cpe,
                        "title": (_description_title(cve) or f"{cve_id} affects {tech.name}")[:500],
                        "description": desc[:4000],
                        "cvss_score": cvss,
                        "cvss_vector": vector,
                        "severity": sev,
                        "cwe": cwe,
                        "kev": kev,
                        "kev_due_date": kev_meta.get("dueDate") if kev_meta else None,
                        "kev_ransomware": bool(kev_meta and kev_meta.get("ransomware")),
                        "exploit_available": exploit,
                        "source": "NVD CVE API 2.0" + (" + CISA KEV" if kev else ""),
                        "evidence": {
                            "cpe_query": cpe,
                            "version_observed": tech.version,
                            "technology_evidence": tech.evidence,
                            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                            "kev": kev_meta,
                            "published": cve.get("published"),
                            "last_modified": cve.get("lastModified"),
                        },
                        "confidence": 0.85 if kev else 0.75,
                        "validation_state": "Corroborated",
                        "risk_score": base_risk,
                    },
                    ["company_id", "hostname", "cve_id", "product", "version"],
                    ["investigation_id", "technology_id", "cpe", "title", "description", "cvss_score", "cvss_vector", "severity", "cwe", "kev", "kev_due_date", "kev_ransomware", "exploit_available", "source", "evidence", "confidence", "validation_state", "risk_score"],
                )
                matches_saved += 1
                unique_cves.add(cve_id)
                if kev:
                    kev_count += 1
                fk = f"{cve_id}|{tech.name}|{tech.version}"
                finfo = finding_cache.setdefault(fk, {"hosts": set(), "tech": tech, "cve": cve, "cvss": cvss, "vector": vector, "sev": sev, "kev_meta": kev_meta, "cwe": cwe, "risk": 0.0, "cpe": cpe})
                finfo["hosts"].add(tech.hostname)
                finfo["risk"] = max(finfo["risk"], base_risk)

    for finfo in finding_cache.values():
        cve_id = finfo["cve"]["id"]
        tech = finfo["tech"]
        kev_meta = finfo["kev_meta"]
        hosts = sorted(finfo["hosts"])
        await add_finding(
            ctx,
            collector="vulnerabilities",
            category="vulnerability",
            title=f"{cve_id} matched {tech.name} {tech.version} on {len(hosts)} host(s)",
            description=(
                f"NVD returned {cve_id} for the observed product/version CPE {finfo['cpe']}. "
                f"CVSS: {finfo['cvss'] if finfo['cvss'] is not None else 'not available'}. "
                + ("This CVE is listed in CISA KEV as known exploited. " if kev_meta else "This CVE is not in the current CISA KEV catalog. ")
                + "A product/version CPE match is strong evidence, but confirm the running build and backported fixes before treating it as exploitable. "
                + f"Affected host(s): {', '.join(hosts[:10])}."
            ),
            severity=finfo["sev"],
            confidence=0.85 if kev_meta else 0.75,
            risk_score=float(finfo["risk"]),
            verification_state="Corroborated",
            asset=hosts[0] if hosts else tech.hostname,
            source="NVD CVE API 2.0" + (" + CISA KEV" if kev_meta else ""),
            discovery_method="version-aware CPE matching (cpeName query)",
            details={
                "cve_id": cve_id, "product": tech.name, "version": tech.version, "cpe": finfo["cpe"], "cvss": finfo["cvss"], "cvss_vector": finfo["vector"],
                "cwe": finfo["cwe"], "kev": bool(kev_meta), "kev_meta": kev_meta, "hosts": hosts,
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "validation_note": "CPE match from NVD virtual CPE query; not a live exploit test.",
            },
        )

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="vulnerability_correlation",
        content={"queries": nvd_raw, "kev_count": _kev_cache.get("count"), "kev_error": kev_err, "matches": matches_saved, "unique_cves": sorted(unique_cves), "errors": errors, "truncated_cpes": truncated},
        source="NVD CVE API 2.0 + CISA KEV",
        discovery_method="version-aware CPE matching; KEV join",
        asset=ctx.domain,
    )
    await add_finding(
        ctx,
        collector="vulnerabilities",
        category="vulnerability",
        title=f"{len(unique_cves)} CVE(s) correlated to observed product versions across {matches_saved} host match(es)",
        description=f"Queried NVD with {len(selected)} exact versioned CPE(s). {kev_count} match(es) are listed in CISA KEV. {skipped_unversioned} technology observation(s) were not correlated because no version or CPE mapping was available."
        + (f" {len(ordered_groups) - len(selected)} CPE(s) were not queried because of the {MAX_UNIQUE_CPES}-CPE bound per run." if truncated else "")
        + (" Some lookups failed; see details." if errors else ""),
        severity="info",
        confidence=0.85,
        asset=ctx.domain,
        source="NVD CVE API 2.0 + CISA KEV",
        discovery_method="version-aware CPE matching",
        evidence_id=evidence.id,
        details={"cpes_queried": len(selected), "cves_matched": len(unique_cves), "matches": matches_saved, "kev_matches": kev_count, "skipped_unversioned": skipped_unversioned, "truncated": truncated, "errors": errors},
    )
    add_timeline(ctx, "collector_completed", f"Vulnerability correlation saved {matches_saved} matches across {len(unique_cves)} CVE(s).")
    return CollectorResult(
        records=matches_saved,
        partial=bool(errors and matches_saved),
        error=("Some vulnerability lookups failed: " + " | ".join(errors[:3])) if errors and matches_saved else None,
        source_meta={"cpes_queried": len(selected), "cves_matched": len(unique_cves), "matches": matches_saved, "kev_matches": kev_count, "skipped_unversioned": skipped_unversioned, "truncated": truncated, "errors": errors},
    )


def _description_title(cve: dict[str, Any]) -> str | None:
    desc = _description(cve)
    if not desc:
        return None
    return desc.split(". ")[0][:300]
