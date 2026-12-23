from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select

from ...models import ApiIntegration, Repository
from ..domain import get_site_label
from ..evidence import save_evidence
from ..http_safe import USER_AGENT
from ..providers import effective_credentials
from .base import CollectorContext, CollectorError, CollectorResult, add_finding, add_timeline, now, upsert


def _dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


async def run(ctx: CollectorContext) -> CollectorResult:
    observed = now()
    label = get_site_label(ctx.domain)
    sources_used: list[str] = []
    errors: list[str] = []
    repos: list[dict[str, Any]] = []
    raw_evidence: dict[str, Any] = {}
    rate_notes: list[str] = []

    gh_integration = await ctx.session.get(ApiIntegration, "github")
    gh_creds = effective_credentials("github", gh_integration)
    gl_integration = await ctx.session.get(ApiIntegration, "gitlab")
    gl_creds = effective_credentials("gitlab", gl_integration)

    async with httpx.AsyncClient(timeout=15, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
        # ---------------- GitHub ----------------
        gh_headers: dict[str, str] = {}
        if gh_creds.get("token"):
            gh_headers["Authorization"] = f"Bearer {gh_creds['token']}"
        gh_ok = False
        gh_items: dict[str, dict[str, Any]] = {}
        try:
            r = await client.get(
                "https://api.github.com/search/repositories",
                params={"q": f"{ctx.domain} in:name,description,readme", "per_page": 20, "sort": "updated"},
                headers=gh_headers,
            )
            if r.status_code == 200:
                gh_ok = True
                for item in r.json().get("items", []):
                    if item.get("fork"):
                        continue
                    gh_items[str(item["id"])] = {"item": item, "matched": f"domain:{ctx.domain}", "official": False}
            elif r.status_code in (403, 429):
                reset = r.headers.get("x-ratelimit-reset")
                errors.append(f"GitHub rate limit reached (HTTP {r.status_code}); reset epoch: {reset or 'unknown'}.")
            else:
                errors.append(f"GitHub repository search returned HTTP {r.status_code}.")

            # Organization identity lookup: only exact login match against the domain label.
            if gh_ok:
                ru = await client.get("https://api.github.com/search/users", params={"q": f"{label} type:org", "per_page": 5}, headers=gh_headers)
                if ru.status_code == 200:
                    for org in ru.json().get("items", [])[:3]:
                        login = str(org.get("login", ""))
                        if login.lower() != label.lower():
                            continue
                        org_detail = await client.get(f"https://api.github.com/orgs/{login}", headers=gh_headers)
                        org_meta = org_detail.json() if org_detail.status_code == 200 else {}
                        org_domain_match = ctx.domain in f"{org_meta.get('blog','')} {org_meta.get('name','')} {org_meta.get('description','')}".lower() or login.lower() == label.lower()
                        ro = await client.get(f"https://api.github.com/orgs/{login}/repos", params={"per_page": 30, "sort": "pushed", "type": "public"}, headers=gh_headers)
                        if ro.status_code == 200:
                            for item in ro.json():
                                if item.get("fork"):
                                    continue
                                gh_items[str(item["id"])] = {
                                    "item": item,
                                    "matched": f"organization login '{login}' matches domain label '{label}'",
                                    "official": org_domain_match,
                                    "org": {"login": login, "name": org_meta.get("name"), "blog": org_meta.get("blog"), "html_url": org.get("html_url")},
                                }
                raw_evidence["github_search_ok"] = True
        except httpx.HTTPError as exc:
            errors.append(f"GitHub request failed: {exc.__class__.__name__}")
        raw_evidence["github_count"] = len(gh_items)

        if gh_items:
            sources_used.append("GitHub REST API")
        for ext_id, wrap in gh_items.items():
            item = wrap["item"]
            homepage = str(item.get("homepage") or "")
            desc = str(item.get("description") or "")
            domain_ref = 1 if (ctx.domain in (desc + " " + item.get("full_name", "") + " " + homepage).lower()) else 0
            if wrap.get("official"):
                domain_ref = max(domain_ref, 1)
            repos.append(
                {
                    "provider": "github",
                    "external_id": ext_id[:120],
                    "full_name": str(item.get("full_name", ""))[:300],
                    "html_url": str(item.get("html_url", ""))[:500],
                    "description": desc[:2000] or None,
                    "language": item.get("language"),
                    "default_branch": item.get("default_branch"),
                    "last_pushed_at": _dt(item.get("pushed_at") or item.get("updated_at")),
                    "domain_references": domain_ref,
                    "visibility": "public",
                    "meta": {
                        "matched_by": wrap["matched"],
                        "official_identity_candidate": bool(wrap.get("official")),
                        "org": wrap.get("org"),
                        "homepage": homepage or None,
                        "stars": item.get("stargazers_count"),
                        "topics": item.get("topics", [])[:20],
                        "archived": item.get("archived"),
                        "fork": item.get("fork"),
                        "created_at": item.get("created_at"),
                    },
                    "source_url": str(item.get("html_url", "")),
                }
            )

        # ---------------- GitLab ----------------
        gl_headers: dict[str, str] = {}
        if gl_creds.get("token"):
            gl_headers["PRIVATE-TOKEN"] = gl_creds["token"]
        gl_items: list[dict[str, Any]] = []
        try:
            r = await client.get(
                "https://gitlab.com/api/v4/projects",
                params={"search": ctx.domain, "per_page": 20, "visibility": "public", "order_by": "last_activity_at"},
                headers=gl_headers,
            )
            if r.status_code == 200:
                gl_items = r.json() if isinstance(r.json(), list) else []
            elif r.status_code == 429:
                errors.append("GitLab rate limit reached (HTTP 429).")
            else:
                errors.append(f"GitLab project search returned HTTP {r.status_code}.")
        except httpx.HTTPError as exc:
            errors.append(f"GitLab request failed: {exc.__class__.__name__}")
        raw_evidence["gitlab_count"] = len(gl_items)
        if gl_items:
            sources_used.append("GitLab REST API")
        for item in gl_items:
            ns = item.get("namespace") or {}
            desc = str(item.get("description") or "")
            url = str(item.get("web_url", ""))
            repos.append(
                {
                    "provider": "gitlab",
                    "external_id": str(item.get("id", ""))[:120],
                    "full_name": str(item.get("path_with_namespace", ""))[:300],
                    "html_url": url[:500],
                    "description": desc[:2000] or None,
                    "language": None,
                    "default_branch": item.get("default_branch"),
                    "last_pushed_at": _dt(item.get("last_activity_at")),
                    "domain_references": 1 if ctx.domain in (desc + " " + url).lower() else 0,
                    "visibility": "public",
                    "meta": {
                        "matched_by": f"domain:{ctx.domain}",
                        "official_identity_candidate": str(ns.get("path", "")).lower() == label.lower(),
                        "namespace": ns.get("full_path"),
                        "stars": item.get("star_count"),
                        "topics": item.get("topics", [])[:20],
                        "source_url": url,
                    },
                    "source_url": url,
                }
            )

    if not sources_used and errors:
        raise CollectorError("Repository discovery failed. " + " | ".join(errors))

    stored = 0
    official_count = 0
    for repo in repos:
        official = bool(repo["meta"].get("official_identity_candidate"))
        if official:
            official_count += 1
        await upsert(
            ctx.session,
            Repository,
            {
                "tenant_id": ctx.tenant_id,
                "company_id": ctx.company_id,
                "investigation_id": ctx.investigation_id,
                "provider": repo["provider"],
                "external_id": repo["external_id"],
                "full_name": repo["full_name"],
                "html_url": repo["html_url"],
                "description": repo["description"],
                "visibility": repo["visibility"],
                "language": repo["language"],
                "default_branch": repo["default_branch"],
                "last_pushed_at": repo["last_pushed_at"],
                "domain_references": repo["domain_references"],
                "meta": repo["meta"],
                "first_seen": observed,
                "observed_at": observed,
            },
            ["company_id", "provider", "external_id"],
            ["investigation_id", "full_name", "html_url", "description", "visibility", "language", "default_branch", "last_pushed_at", "domain_references", "meta", "observed_at"],
        )
        stored += 1
        await add_finding(
            ctx,
            collector="repositories",
            category="repositories",
            title=("Likely official repository: " if official else "Public repository referencing the company: ") + repo["full_name"],
            description=(
                f"{'Organization identity indicates this is a likely official repository. ' if official else 'This public repository matched a search for the company domain; ownership is not verified. '}"
                f"Matched by {repo['meta'].get('matched_by')}. "
                + (f"Description: {repo['description'][:300]}" if repo.get("description") else "No description was provided.")
            ),
            severity="info",
            confidence=0.85 if official else 0.65,
            verification_state="Corroborated" if official else "Candidate",
            asset=repo["full_name"],
            source=repo["source_url"],
            discovery_method="GitHub/GitLab public repository search",
            details={"provider": repo["provider"], "url": repo["html_url"], "language": repo["language"], "last_pushed_at": repo["last_pushed_at"].isoformat() if repo["last_pushed_at"] else None, "meta": repo["meta"]},
        )

    evidence = await save_evidence(
        ctx.session,
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        kind="repository_discovery",
        content={**raw_evidence, "repositories": [{k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in r.items()} for r in repos], "errors": errors},
        source=", ".join(sources_used) or "GitHub/GitLab public APIs",
        discovery_method="official repository search APIs",
        asset=ctx.domain,
    )
    await add_finding(
        ctx,
        collector="repositories",
        category="repositories",
        title=f"{stored} public repositor{'y' if stored == 1 else 'ies'} discovered ({official_count} likely official)",
        description=f"Sources: {', '.join(sources_used) or 'none available'}. Discovered repositories are public. Mention-based matches are candidates, not confirmed company ownership."
        + (" " + " ".join(errors) if errors else ""),
        severity="info",
        confidence=0.8,
        asset=ctx.domain,
        source=", ".join(sources_used),
        discovery_method="GitHub/GitLab public repository search",
        evidence_id=evidence.id,
        details={"total": stored, "official_candidates": official_count, "sources": sources_used, "errors": errors, "rate_notes": rate_notes},
    )
    add_timeline(ctx, "collector_completed", f"Repository collector stored {stored} public repositories.")
    return CollectorResult(
        records=stored,
        partial=bool(errors and stored),
        error=("Some repository sources failed: " + " | ".join(errors)) if errors and stored else None,
        source_meta={"sources": sources_used, "total": stored, "official_candidates": official_count, "errors": errors},
    )
