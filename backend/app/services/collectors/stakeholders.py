from __future__ import annotations

from typing import Any

import httpx
from bs4 import BeautifulSoup
from sqlalchemy import select

from ...models import Stakeholder, WebService
from ..domain import get_site_label
from ..evidence import save_evidence
from ..http_safe import USER_AGENT, FetchError, UnsafeTargetError, safe_request
from .base import CollectorContext, CollectorResult, add_finding, add_timeline, now, upsert

WIKIDATA_API = "https://www.wikidata.org/w/api.php"
POSITION_PROPS = {
    "P169": "Chief Executive Officer",
    "P488": "Chairperson",
    "P1037": "Director / Manager",
    "P112": "Founded by",
    "P3320": "Board member",
    "P108": "Employer",
}
SOCIAL_HOSTS = {
    "linkedin.com": "LinkedIn",
    "twitter.com": "X (Twitter)",
    "x.com": "X (Twitter)",
    "facebook.com": "Facebook",
    "instagram.com": "Instagram",
    "youtube.com": "YouTube",
    "github.com": "GitHub",
}


def _social_kind(url: str) -> str | None:
    low = url.lower()
    for host, name in SOCIAL_HOSTS.items():
        if f"//{host}/" in low or f"//www.{host}/" in low:
            return name
    return None


async def run(ctx: CollectorContext) -> CollectorResult:
    observed = now()
    errors: list[str] = []
    sources: list[str] = []
    stakeholders: list[dict[str, Any]] = []
    official_links: list[dict[str, str]] = []
    raw: dict[str, Any] = {}
    label = get_site_label(ctx.domain)

    # 1) Wikidata public company search (lawfully accessible public organizational data).
    try:
        async with httpx.AsyncClient(timeout=12, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
            sr = await client.get(
                WIKIDATA_API,
                params={"action": "wbsearchentities", "search": f"{ctx.company_name} {ctx.domain}", "language": "en", "format": "json", "limit": 5, "type": "item"},
            )
            if sr.status_code != 200:
                errors.append(f"Wikidata search returned HTTP {sr.status_code}.")
            else:
                hits = sr.json().get("search", [])
                entity_ids = [h["id"] for h in hits[:4] if h.get("id")]
                if entity_ids:
                    er = await client.get(
                        WIKIDATA_API,
                        params={"action": "wbgetentities", "ids": "|".join(entity_ids), "props": "labels|descriptions|claims|sitelinks", "languages": "en", "format": "json"},
                    )
                    if er.status_code == 200:
                        entities = er.json().get("entities", {})
                        raw["wikidata"] = {}
                        for eid, ent in entities.items():
                            claims = ent.get("claims", {})
                            raw["wikidata"][eid] = {"label": (ent.get("labels", {}).get("en") or {}).get("value"), "url": f"https://www.wikidata.org/wiki/{eid}"}
                            # Only use entities that clearly refer to the company (label/description match or official website domain).
                            label_text = ((ent.get("labels", {}).get("en") or {}).get("value") or "").lower()
                            desc_text = ((ent.get("descriptions", {}).get("en") or {}).get("value") or "").lower()
                            off_site = ""
                            official_prop = claims.get("P856") or []
                            for c in official_prop[:2]:
                                try:
                                    off_site += " " + str(c["mainsnak"]["datavalue"]["value"]).lower()
                                except (KeyError, TypeError):
                                    pass
                            match_strength = 0
                            if ctx.domain in off_site:
                                match_strength += 3
                            if label.lower().replace(" ", "") in label_text.replace(" ", ""):
                                match_strength += 1
                            if any(w in desc_text for w in ("company", "corporation", "business", "enterprise", "organization", "software", "technology", "bank", "retailer")):
                                match_strength += 1
                            if match_strength < 2:
                                continue
                            sources.append("Wikidata")
                            company_label = (ent.get("labels", {}).get("en") or {}).get("value") or ctx.company_name
                            for person in claims.get("P112", [])[:10]:  # founded by
                                try:
                                    pid = person["mainsnak"]["datavalue"]["value"]["id"]
                                except (KeyError, TypeError):
                                    continue
                                pr = await client.get(WIKIDATA_API, params={"action": "wbgetentities", "ids": pid, "props": "labels|descriptions", "languages": "en", "format": "json"})
                                if pr.status_code == 200:
                                    p_ent = pr.json().get("entities", {}).get(pid, {})
                                    name = (p_ent.get("labels", {}).get("en") or {}).get("value")
                                    if name:
                                        stakeholders.append({
                                            "name": name, "title": "Founder", "role": "founder", "source": "Wikidata",
                                            "source_url": f"https://www.wikidata.org/wiki/{pid}", "confidence": 0.8, "verification_state": "Corroborated",
                                            "meta": {"company_entity": eid, "company": company_label, "position_property": "P112"},
                                        })
                            for prop, title in POSITION_PROPS.items():
                                if prop in ("P112", "P108"):
                                    continue
                                for claim in claims.get(prop, [])[:10]:
                                    try:
                                        pid = claim["mainsnak"]["datavalue"]["value"]["id"]
                                    except (KeyError, TypeError):
                                        continue
                                    pr = await client.get(WIKIDATA_API, params={"action": "wbgetentities", "ids": pid, "props": "labels|descriptions", "languages": "en", "format": "json"})
                                    if pr.status_code != 200:
                                        continue
                                    p_ent = pr.json().get("entities", {}).get(pid, {})
                                    name = (p_ent.get("labels", {}).get("en") or {}).get("value")
                                    if not name:
                                        continue
                                    qualifiers = claim.get("qualifiers", {})
                                    start = None
                                    try:
                                        start = qualifiers["P580"][0]["datavalue"]["value"]["time"]
                                    except (KeyError, TypeError, IndexError):
                                        pass
                                    stakeholders.append({
                                        "name": name, "title": title, "role": "leadership", "source": "Wikidata",
                                        "source_url": f"https://www.wikidata.org/wiki/{pid}", "confidence": 0.85, "verification_state": "Corroborated",
                                        "meta": {"company_entity": eid, "company": company_label, "position_property": prop, "since": start},
                                    })
                raw["search_hits"] = hits[:5]
                raw["query"] = f"{ctx.company_name} {ctx.domain}"
    except (httpx.HTTPError, ValueError) as exc:
        errors.append(f"Wikidata lookup failed: {exc.__class__.__name__}")

    # 2) Official website social/contact links from stored web responses (no extra active request needed when snapshots exist).
    try:
        services = (await ctx.session.execute(select(WebService).where(WebService.company_id == ctx.company_id, WebService.hostname == ctx.domain))).scalars().all()
        site_url = next((s.final_url or s.url for s in services if s.scheme == "https"), None)
        if site_url:
            from ...models import Evidence
            from ..evidence import read_artifact
            import json

            html = ""
            ev_service = next((s for s in services if s.evidence_id), None)
            if ev_service and ev_service.evidence_id:
                ev = await ctx.session.get(Evidence, ev_service.evidence_id)
                if ev and ev.storage_uri:
                    try:
                        snap = json.loads(read_artifact(ev.storage_uri).decode("utf-8"))
                        html = str(((snap.get("https") if ev_service.scheme == "https" else snap.get("http")) or {}).get("body_excerpt") or "")
                    except Exception:
                        html = ""
            if html:
                soup = BeautifulSoup(html, "html.parser")
                seen_links: set[str] = set()
                for a in soup.find_all("a", href=True):
                    href = str(a["href"]).strip()
                    if href.startswith("mailto:"):
                        addr = href[7:].split("?")[0].strip().lower()
                        if addr and "@" in addr and addr not in seen_links and len(addr) < 254:
                            seen_links.add(addr)
                            official_links.append({"kind": "email", "value": addr, "source_url": site_url, "source": "official website"})
                        continue
                    if not href.startswith(("http://", "https://")):
                        continue
                    kind = _social_kind(href)
                    if kind and href not in seen_links:
                        seen_links.add(href)
                        official_links.append({"kind": kind, "value": href[:500], "source_url": site_url, "source": "official website link"})
                if official_links:
                    sources.append("official website")
            else:
                # Bounded fetch of the verified in-scope website when no snapshot is available.
                try:
                    resp = await safe_request(site_url, timeout=10, max_bytes=300_000)
                    soup = BeautifulSoup(resp.content[:400_000], "html.parser")
                    for a in soup.find_all("a", href=True)[:400]:
                        href = str(a["href"]).strip()
                        if href.startswith("mailto:"):
                            addr = href[7:].split("?")[0].strip().lower()
                            if addr and "@" in addr:
                                official_links.append({"kind": "email", "value": addr[:254], "source_url": site_url, "source": "official website"})
                        elif href.startswith(("http://", "https://")):
                            kind = _social_kind(href)
                            if kind:
                                official_links.append({"kind": kind, "value": href[:500], "source_url": site_url, "source": "official website link"})
                    if official_links:
                        sources.append("official website")
                except (FetchError, UnsafeTargetError):
                    pass
    except Exception as exc:
        errors.append(f"Official website link extraction failed: {exc.__class__.__name__}")

    # Deduplicate email links and keep at most 15 social links.
    dedup_links: dict[tuple[str, str], dict[str, str]] = {}
    for link in official_links:
        dedup_links.setdefault((link["kind"], link["value"]), link)
    links = list(dedup_links.values())[:30]

    stored_people = 0
    seen_people: set[str] = set()
    for s in stakeholders:
        key = f"{s['name'].lower()}|{s['title']}|{s['source']}"
        if key in seen_people:
            continue
        seen_people.add(key)
        await upsert(
            ctx.session,
            Stakeholder,
            {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "dedupe_key": key[:300],
                "name": s["name"][:240],
                "title": s["title"],
                "role": s["role"],
                "source": s["source"],
                "source_url": s["source_url"],
                "confidence": s["confidence"],
                "verification_state": s["verification_state"],
                "meta": s["meta"],
                "observed_at": observed,
            },
            ["company_id", "dedupe_key"],
            ["investigation_id", "title", "role", "source_url", "confidence", "verification_state", "meta", "observed_at"],
        )
        stored_people += 1
        await add_finding(
            ctx,
            collector="stakeholders",
            category="stakeholders",
            title=f"Public leadership reference: {s['name']} — {s['title']}",
            description=f"Public Wikidata record links {s['name']} to {ctx.company_name} as {s['title']}. Confirm against the company's official disclosures before relying on this reference.",
            severity="info",
            confidence=s["confidence"],
            verification_state=s["verification_state"],
            asset=s["name"],
            source=s["source_url"],
            discovery_method="Wikidata public entity lookup",
            details={**s["meta"], "source_url": s["source_url"]},
        )

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="stakeholder_references",
        content={"wikidata": raw, "official_links": links, "stakeholders": stakeholders, "errors": errors},
        source=", ".join(sorted(set(sources))) or "Wikidata / official website",
        discovery_method="lawful public organizational lookup; minimal personal data",
        asset=ctx.domain,
    )
    await add_finding(
        ctx,
        collector="stakeholders",
        category="stakeholders",
        title=f"{stored_people} public leadership reference(s) and {len(links)} official link(s) discovered",
        description=("Sources: " + ", ".join(sorted(set(sources))) + ". " if sources else "No matching public profile was found. ")
        + "Only lawfully accessible public organizational information was collected. Source and confidence are shown for each reference.",
        severity="info",
        confidence=0.75,
        asset=ctx.domain,
        source=", ".join(sorted(set(sources))) or "public sources",
        discovery_method="Wikidata entity search and official website link extraction",
        evidence_id=evidence.id,
        details={"leadership_references": stored_people, "official_links": len(links), "errors": errors},
    )
    add_timeline(ctx, "collector_completed", f"Stakeholder collector saved {stored_people} leadership reference(s).")
    return CollectorResult(
        records=stored_people + len(links),
        partial=bool(errors and (stored_people or links)),
        error=("Some stakeholder sources failed: " + "; ".join(errors)) if errors and (stored_people or links) else None,
        source_meta={"sources": sorted(set(sources)), "leadership_references": stored_people, "official_links": len(links), "links": links, "errors": errors},
    )
