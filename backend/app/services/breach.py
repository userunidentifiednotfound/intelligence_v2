from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ..models import (
    ApiIntegration,
    BreachAccessAudit,
    BreachCompanyMatch,
    BreachEvent,
    BreachIdentifier,
    BreachProviderStatus,
    BreachRecord,
    BreachSource,
    BreachSyncJob,
    Company,
    ProviderStatus,
    ThreatEvent,
)
from .http_safe import USER_AGENT
from .providers import PROVIDER_MAP, effective_credentials

HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(value: str | None) -> str:
    return re.sub(r"\s+", " ", HTML_TAG_RE.sub(" ", value or "")).strip()


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(value[: len(fmt) + 2], fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def _store_record(
    session,
    company: Company,
    *,
    provider: str,
    breach_name: str,
    identifier: str,
    identifier_type: str = "email",
    data_categories: list[str],
    password_exposed: bool,
    exposure_date: datetime | None,
    provider_reference: str | None,
    confidence: float,
    verification_state: str,
    meta: dict[str, Any],
) -> bool:
    existing = (
        await session.execute(
            select(BreachRecord).where(
                BreachRecord.company_id == company.id,
                BreachRecord.provider == provider,
                BreachRecord.breach_name == breach_name[:300],
                BreachRecord.identifier == identifier[:320],
            )
        )
    ).scalar_one_or_none()
    if existing is None:
        record = BreachRecord(
            tenant_id=company.tenant_id, company_id=company.id, provider=provider, breach_name=breach_name[:300],
            identifier=identifier[:320], identifier_type=identifier_type, exposure_date=exposure_date,
            data_categories=data_categories, password_exposed=password_exposed, password_material_stored=False,
            provider_reference=(provider_reference or "")[:300] or None, confidence=confidence,
            verification_state=verification_state, meta=meta,
        )
        session.add(record)
        await session.flush()
        session.add(BreachEvent(tenant_id=company.tenant_id, company_id=company.id, breach_record_id=record.id, event_type="exposure_discovered", meta={"provider": provider, "breach_name": breach_name}))
        session.add(BreachCompanyMatch(tenant_id=company.tenant_id, company_id=company.id, breach_record_id=record.id, match_type="domain", identifier=identifier, confidence=confidence))
        session.add(ThreatEvent(
            tenant_id=company.tenant_id, company_id=company.id, event_type="breach_exposure",
            title=f"Breach exposure: {breach_name} ({provider})",
            description=f"Identifier {identifier} appears in breach '{breach_name}' from {provider}. Password material exposed: {'yes' if password_exposed else 'no or unknown'}. A breach record is exposure, not evidence of active compromise.",
            severity="high" if password_exposed else "medium", source=PROVIDER_MAP[provider].display_name,
            occurred_at=exposure_date or datetime.now(timezone.utc), meta={"breach_record_id": str(record.id), "breach_name": breach_name, "provider": provider, "password_exposed": password_exposed},
        ))
        created = True
    else:
        existing.data_categories = data_categories
        existing.password_exposed = password_exposed
        existing.exposure_date = exposure_date or existing.exposure_date
        existing.meta = meta
        existing.verification_state = verification_state
        record = existing
        created = False
    ident = (
        await session.execute(select(BreachIdentifier).where(BreachIdentifier.company_id == company.id, BreachIdentifier.identifier == identifier[:320]))
    ).scalar_one_or_none()
    if ident is None:
        session.add(BreachIdentifier(tenant_id=company.tenant_id, company_id=company.id, identifier=identifier[:320], identifier_type=identifier_type, source=provider))
    return created


async def _sync_hibp(session, company: Company, creds: dict[str, str]) -> tuple[int, str | None]:
    api_key = creds.get("api_key")
    if not api_key:
        return 0, "Have I Been Pwned API key is not configured."
    headers = {"User-Agent": USER_AGENT, "hibp-api-key": api_key, "Accept": "application/json"}
    async with httpx.AsyncClient(timeout=20, headers=headers) as client:
        r = await client.get(f"https://haveibeenpwned.com/api/v3/breacheddomain/{company.primary_domain}")
        if r.status_code == 404:
            return 0, None
        if r.status_code == 401:
            return 0, "Have I Been Pwned rejected the API key (HTTP 401)."
        if r.status_code == 403:
            return 0, "The Have I Been Pwned key does not include domain search (Pwned 1 plan or higher required)."
        if r.status_code == 429:
            return 0, "Have I Been Pwned rate limit reached (HTTP 429)."
        if r.status_code != 200:
            return 0, f"Have I Been Pwned domain search returned HTTP {r.status_code}."
        mapping = r.json()
        if not isinstance(mapping, dict):
            return 0, "Have I Been Pwned returned an unexpected response shape."
        breach_names: list[str] = []
        for emails_breaches in mapping.values():
            for bn in emails_breaches or []:
                if bn not in breach_names:
                    breach_names.append(bn)
        metadata: dict[str, dict[str, Any]] = {}
        for bn in breach_names[:60]:
            try:
                br = await client.get(f"https://haveibeenpwned.com/api/v3/breach/{bn}")
                if br.status_code == 200:
                    metadata[bn] = br.json()
            except httpx.HTTPError:
                pass
        created = 0
        for alias, breach_list in mapping.items():
            # HIBP returns aliases without the domain for domain searches.
            email = alias if "@" in alias else f"{alias}@{company.primary_domain}"
            if not email.lower().endswith("@" + company.primary_domain.lower()):
                continue
            for bn in breach_list or []:
                meta_raw = metadata.get(bn, {})
                classes = list(meta_raw.get("DataClasses") or [])
                name = str(meta_raw.get("Title") or meta_raw.get("Name") or bn)[:300]
                pwned = "Passwords" in classes
                meta = {
                    "breach_date": meta_raw.get("BreachDate"), "added_date": meta_raw.get("AddedDate"),
                    "pwn_count": meta_raw.get("PwnCount"), "is_verified": meta_raw.get("IsVerified"),
                    "is_fabricated": meta_raw.get("IsFabricated"), "is_sensitive": meta_raw.get("IsSensitive"),
                    "is_retired": meta_raw.get("IsRetired"), "is_spam_list": meta_raw.get("IsSpamList"),
                    "domain": meta_raw.get("Domain"), "description": _strip_html(meta_raw.get("Description"))[:500],
                }
                was_new = await _store_record(
                    session, company, provider="haveibeenpwned", breach_name=name, identifier=email, identifier_type="email",
                    data_categories=classes, password_exposed=pwned, exposure_date=_parse_date(meta_raw.get("BreachDate")),
                    provider_reference=bn, confidence=0.9 if meta_raw.get("IsVerified") else 0.75,
                    verification_state="Corroborated" if meta_raw.get("IsVerified") else "Observed", meta=meta,
                )
                created += 1 if was_new else 0
    return created, None


DEHASHED_CATEGORY_MAP = {
    "email": "Email addresses", "username": "Usernames", "name": "Names", "address": "Physical addresses",
    "phone": "Phone numbers", "ip_address": "IP addresses", "vin": "Vehicle identifiers", "password": "Passwords",
    "hashed_password": "Hashed passwords", "database_name": "Breach source",
}


async def _sync_dehashed(session, company: Company, creds: dict[str, str]) -> tuple[int, str | None]:
    email = creds.get("email")
    api_key = creds.get("api_key")
    if not email or not api_key:
        return 0, "DeHashed email and API key are required."
    async with httpx.AsyncClient(timeout=25, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, auth=(email, api_key)) as client:
        r = await client.get("https://api.dehashed.com/search", params={"query": f"domain:{company.primary_domain}", "size": 100})
        if r.status_code in (401, 403):
            return 0, f"DeHashed rejected the credentials (HTTP {r.status_code})."
        if r.status_code == 429:
            return 0, "DeHashed rate limit reached (HTTP 429)."
        if r.status_code != 200:
            return 0, f"DeHashed returned HTTP {r.status_code}."
        body = r.json()
        entries = body.get("entries") if isinstance(body, dict) else None
        if entries is None:
            return 0, "DeHashed returned an unexpected response shape."
        created = 0
        for entry in (entries or [])[:500]:
            if not isinstance(entry, dict):
                continue
            addr = str(entry.get("email") or "").strip().lower()
            if not addr or not addr.endswith("@" + company.primary_domain.lower()):
                continue
            categories = []
            for key, label in DEHASHED_CATEGORY_MAP.items():
                if entry.get(key) not in (None, "", "null"):
                    if label not in categories:
                        categories.append(label)
            pwned = bool(entry.get("password") or entry.get("hashed_password"))
            breach_name = str(entry.get("database_name") or "Unknown breach")[:300]
            # Password values are deliberately never read into storage, logs or evidence.
            meta = {
                "hashed_password_exposed": bool(entry.get("hashed_password")),
                "username_exposed": bool(entry.get("username")),
                "ip_exposed": bool(entry.get("ip_address")),
                "password_material_stored": False,
            }
            was_new = await _store_record(
                session, company, provider="dehashed", breach_name=breach_name, identifier=addr, identifier_type="email",
                data_categories=categories, password_exposed=pwned, exposure_date=None,
                provider_reference=str(entry.get("id") or ""), confidence=0.75, verification_state="Observed", meta=meta,
            )
            if was_new:
                created += 1
    return created, None


async def _sync_darkweb_id(session, company: Company, creds: dict[str, str]) -> tuple[int, str | None]:
    if not creds.get("base_url") or not creds.get("api_key"):
        return 0, "Dark Web ID requires a provider-issued base URL and API key."
    return 0, "Dark Web ID automatic sync is not enabled: the response mapping must be confirmed against the API specification issued with your Dark Web ID account. The configured endpoint is used for the connection test only."


PROVIDER_SYNCERS = {
    "haveibeenpwned": _sync_hibp,
    "dehashed": _sync_dehashed,
    "darkweb_id": _sync_darkweb_id,
}


async def run_breach_sync(session, company: Company, provider: str, user_id: uuid.UUID | None) -> BreachSyncJob:
    now = datetime.now(timezone.utc)
    job = BreachSyncJob(tenant_id=company.tenant_id, company_id=company.id, provider=provider, status="running", started_at=now, requested_by=user_id)
    session.add(job)
    await session.flush()
    defn = PROVIDER_MAP.get(provider)
    integration = await session.get(ApiIntegration, provider)
    creds = effective_credentials(provider, integration)
    error: str | None = None
    created = 0
    if defn is None or provider not in PROVIDER_SYNCERS:
        error = "Unsupported breach provider."
    elif integration is not None and not integration.is_enabled:
        error = f"{defn.display_name} is disabled."
    else:
        try:
            created, error = await PROVIDER_SYNCERS[provider](session, company, creds)
        except httpx.TimeoutException:
            error = f"{defn.display_name} request timed out."
        except httpx.HTTPError as exc:
            error = f"Network error: {exc.__class__.__name__}"
        except Exception as exc:
            error = f"Sync failed: {exc.__class__.__name__}"
    job.completed_at = datetime.now(timezone.utc)
    job.records_found = created
    job.error = (error or "")[:2000] or None
    job.status = "completed" if not error else "failed"
    bs = (await session.execute(select(BreachSource).where(BreachSource.provider == provider))).scalar_one_or_none()
    if bs:
        bs.last_sync_at = job.completed_at
        bs.status = "connected" if not error else "error"
        bs.last_error = job.error
    if not error:
        status = await session.get(ProviderStatus, provider)
        if status:
            status.status = "connected"
            status.last_success_at = job.completed_at
            status.last_error = None
        bps = await session.get(BreachProviderStatus, provider)
        if bps:
            bps.status = "connected"
            bps.last_success_at = job.completed_at
            bps.last_error = None
    return job
