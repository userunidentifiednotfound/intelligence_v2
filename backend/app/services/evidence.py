from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..models import Evidence, EvidenceAccessLog
from ..security import decrypt_bytes, encrypt_bytes


def evidence_root() -> Path:
    path = Path(get_settings().evidence_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _path_for(sha256: str) -> Path:
    return evidence_root() / sha256[:2] / f"{sha256}.enc"


def write_artifact(content: bytes) -> tuple[str, str]:
    """Write an encrypted, content-addressed artifact. Returns (sha256, storage_uri)."""
    digest = hashlib.sha256(content).hexdigest()
    path = _path_for(digest)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(f".{uuid.uuid4().hex}.tmp")
        tmp.write_bytes(encrypt_bytes(content))
        tmp.replace(path)
    return digest, f"local://evidence/{digest[:2]}/{digest}.enc"


def read_artifact(storage_uri: str) -> bytes:
    if not storage_uri.startswith("local://evidence/"):
        raise ValueError("Unsupported evidence storage URI.")
    rel = storage_uri.removeprefix("local://evidence/")
    path = (evidence_root() / rel).resolve()
    root = evidence_root().resolve()
    if root not in path.parents:
        raise ValueError("Invalid evidence path.")
    return decrypt_bytes(path.read_bytes())


async def save_evidence(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    company_id: uuid.UUID,
    investigation_id: uuid.UUID | None,
    kind: str,
    content: bytes | str | dict | list,
    content_type: str = "application/json",
    source: str | None = None,
    discovery_method: str | None = None,
    asset: str | None = None,
    meta: dict[str, Any] | None = None,
) -> Evidence:
    if isinstance(content, (dict, list)):
        raw = json.dumps(content, sort_keys=True, default=str, indent=2).encode("utf-8")
    elif isinstance(content, str):
        raw = content.encode("utf-8")
    else:
        raw = content
    sha256, uri = write_artifact(raw)
    ev = Evidence(
        tenant_id=tenant_id,
        company_id=company_id,
        investigation_id=investigation_id,
        kind=kind,
        content_type=content_type,
        sha256=sha256,
        storage_uri=uri,
        size_bytes=len(raw),
        source=source,
        discovery_method=discovery_method,
        asset=asset,
        meta=meta or {},
    )
    session.add(ev)
    await session.flush()
    return ev


async def log_evidence_access(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    evidence_id: uuid.UUID,
    user_id: uuid.UUID | None,
    action: str,
    ip_address: str | None = None,
) -> None:
    session.add(
        EvidenceAccessLog(
            tenant_id=tenant_id,
            evidence_id=evidence_id,
            user_id=user_id,
            action=action,
            ip_address=ip_address,
        )
    )


async def get_evidence(session: AsyncSession, evidence_id: uuid.UUID) -> Evidence | None:
    return (await session.execute(select(Evidence).where(Evidence.id == evidence_id))).scalar_one_or_none()
