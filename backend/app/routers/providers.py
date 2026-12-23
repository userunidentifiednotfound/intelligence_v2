from __future__ import annotations

import json
import uuid
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import select

from ..deps import AuthContext, Db, require_perm, CurrentAuth
from ..models import ApiIntegration, AuditLog, BreachSource, ProviderStatus
from ..security import encrypt_secret
from ..services.providers import (
    CATEGORY_LABELS,
    PROVIDERS,
    PROVIDER_MAP,
    effective_credentials,
    mark_status,
    merge_credentials,
    provider_public_dict,
    required_credentials_present,
    test_and_record,
)
from typing import Annotated
from fastapi import Depends

router = APIRouter(prefix="/api/providers", tags=["providers"])
SuperAdmin = Annotated[AuthContext, Depends(require_perm("providers.manage"))]

# SUPER_ADMIN has the wildcard permission, but explicit check keeps the requirement readable.
ALLOWED_CONFIG_KEYS = {"model", "verify_tls", "binary_path", "organization_identifier", "account_id", "api_base_url", "base_url"}


class ProviderUpdate(BaseModel):
    is_enabled: bool | None = None
    credentials: dict[str, Any] | None = None
    config: dict[str, Any] | None = None
    clear_credentials: bool = False
    test: bool = False


async def _require_superadmin(auth: CurrentAuth) -> AuthContext:
    if "SUPER_ADMIN" not in auth.roles:
        raise HTTPException(status_code=403, detail="Only a Super Admin can configure or test integrations.")
    return auth


@router.get("")
async def list_providers(session: Db, auth: CurrentAuth):
    out = []
    for defn in PROVIDERS:
        out.append(await provider_public_dict(session, defn))
    categories = []
    for key, label in CATEGORY_LABELS.items():
        categories.append({"key": key, "label": label, "providers": [p for p in out if p["category"] == key], "connected": sum(1 for p in out if p["category"] == key and p["status"] == "connected")})
    return {"providers": out, "categories": categories, "can_manage": "SUPER_ADMIN" in auth.roles}


@router.put("/{provider}")
async def update_provider(provider: str, body: ProviderUpdate, session: Db, auth: CurrentAuth):
    await _require_superadmin(auth)
    defn = PROVIDER_MAP.get(provider)
    if not defn:
        raise HTTPException(status_code=404, detail="Unknown provider.")
    integration = await session.get(ApiIntegration, provider)
    if integration is None:
        integration = ApiIntegration(provider=provider, category=defn.category, display_name=defn.display_name, is_enabled=True, config={})
        session.add(integration)
        await session.flush()

    allowed_cred_fields = set(defn.credential_fields) | set(defn.optional_credential_fields)
    if body.credentials:
        unknown = sorted(set(body.credentials.keys()) - allowed_cred_fields)
        if unknown:
            raise HTTPException(status_code=422, detail=f"Unknown credential field(s) for {provider}: {', '.join(unknown)}.")
    existing = effective_credentials(provider, integration)
    # For merging, treat env fallback values as not persisted; keep only saved credentials.
    from ..services.providers import decrypt_credentials

    saved = decrypt_credentials(integration)
    merged = merge_credentials(provider, saved, body.credentials, clear=body.clear_credentials)
    changed_keys: list[str] = []
    if body.credentials:
        for k in body.credentials:
            if body.credentials.get(k):
                changed_keys.append(k)
    if body.clear_credentials:
        changed_keys.append("credentials_cleared")

    if body.is_enabled is not None:
        integration.is_enabled = body.is_enabled
        changed_keys.append("is_enabled")

    config = dict(integration.config or {})
    if body.config is not None:
        for key, value in body.config.items():
            if key not in ALLOWED_CONFIG_KEYS:
                continue
            if value in (None, ""):
                config.pop(key, None)
            else:
                if key == "model" and (not isinstance(value, str) or len(value) > 80):
                    raise HTTPException(status_code=422, detail="Model name must be a string of at most 80 characters.")
                if key == "verify_tls" and not isinstance(value, bool):
                    raise HTTPException(status_code=422, detail="verify_tls must be true or false.")
                if key == "base_url":
                    if not isinstance(value, str) or len(value) > 500 or not value.strip().startswith(("http://", "https://")):
                        raise HTTPException(status_code=422, detail="base_url must be an http:// or https:// URL of at most 500 characters.")
                    value = value.strip().rstrip("/")
                config[key] = value
        changed_keys.append("config")

    integration.config = config
    integration.credentials_encrypted = encrypt_secret(json.dumps(merged)) if merged else None
    integration.updated_by = auth.id
    await session.flush()

    if integration.is_enabled:
        if defn.mode in ("api_key", "endpoint") and not required_credentials_present(defn, merged):
            await mark_status(session, provider, "not_configured", error="Missing credentials: " + ", ".join(f for f in defn.credential_fields if not merged.get(f)), details={})
        else:
            await mark_status(session, provider, "untested", error=None, details={"note": "Settings changed. Run a connection test to verify connectivity."})
    else:
        await mark_status(session, provider, "disabled", error="Provider is disabled.", details={})
    status = await session.get(ProviderStatus, provider)
    if defn.category == "breach_intelligence":
        bs = (await session.execute(select(BreachSource).where(BreachSource.provider == provider))).scalar_one_or_none()
        if bs:
            bs.status = status.status if status else "untested"
            bs.last_error = status.last_error if status else None
            bs.organization_identifier = config.get("organization_identifier")
            bs.is_enabled = integration.is_enabled
    session.add(AuditLog(tenant_id=None, user_id=auth.id, action="provider.updated", resource_type="api_integration", resource_id=provider, details={"changed": sorted(set(changed_keys)), "category": defn.category}))
    if body.test:
        await test_and_record(session, provider)
    return await provider_public_dict(session, defn)


@router.post("/{provider}/test")
async def test_provider(provider: str, session: Db, auth: CurrentAuth):
    await _require_superadmin(auth)
    defn = PROVIDER_MAP.get(provider)
    if not defn:
        raise HTTPException(status_code=404, detail="Unknown provider.")
    status = await test_and_record(session, provider)
    session.add(AuditLog(tenant_id=None, user_id=auth.id, action="provider.tested", resource_type="api_integration", resource_id=provider, details={"result": status.status, "latency_ms": status.last_test_latency_ms}))
    await session.flush()
    return await provider_public_dict(session, defn)
