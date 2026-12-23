from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from ...models import AssetRelationship, InvestigationFinding, InvestigationTimeline


@dataclass
class CollectorContext:
    investigation_id: uuid.UUID
    company_id: uuid.UUID
    tenant_id: uuid.UUID
    domain: str
    company_name: str
    scope_mode: str
    session: AsyncSession


@dataclass
class CollectorResult:
    records: int = 0
    partial: bool = False
    error: str | None = None
    source_meta: dict[str, Any] = field(default_factory=dict)


class CollectorError(RuntimeError):
    pass


class NotConfigured(CollectorError):
    """Collector is intentionally not run for this investigation scope or missing integration."""

    def __init__(self, message: str, meta: dict[str, Any] | None = None):
        super().__init__(message)
        self.meta = meta or {}


def now() -> datetime:
    return datetime.now(timezone.utc)


async def upsert(session: AsyncSession, model, values: dict[str, Any], index_elements: list[str], update_cols: list[str] | None = None) -> None:
    stmt = pg_insert(model).values(**values)
    if update_cols is None:
        skip = set(index_elements) | {"id", "created_at", "first_seen", "discovered_at"}
        update_cols = [k for k in values.keys() if k not in skip]
    if update_cols:
        stmt = stmt.on_conflict_do_update(
            index_elements=index_elements,
            set_={c: getattr(stmt.excluded, c) for c in update_cols},
        )
    else:
        stmt = stmt.on_conflict_do_nothing(index_elements=index_elements)
    await session.execute(stmt)


async def add_finding(
    ctx: CollectorContext,
    *,
    collector: str,
    category: str,
    title: str,
    description: str | None = None,
    severity: str = "info",
    confidence: float = 0.7,
    risk_score: float = 0.0,
    verification_state: str = "Observed",
    asset: str | None = None,
    source: str | None = None,
    discovery_method: str | None = None,
    evidence_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> InvestigationFinding:
    finding = InvestigationFinding(
        tenant_id=ctx.tenant_id,
        company_id=ctx.company_id,
        investigation_id=ctx.investigation_id,
        collector=collector,
        category=category,
        title=title[:400],
        description=description,
        severity=severity,
        confidence=confidence,
        risk_score=risk_score,
        verification_state=verification_state,
        asset=asset,
        source=source,
        discovery_method=discovery_method,
        evidence_id=evidence_id,
        details=details or {},
    )
    ctx.session.add(finding)
    return finding


async def add_relationship(
    ctx: CollectorContext,
    *,
    source_type: str,
    source_id: str,
    source_label: str,
    target_type: str,
    target_id: str,
    target_label: str,
    relationship: str,
    evidence: dict[str, Any] | None = None,
    confidence: float = 0.7,
) -> None:
    await upsert(
        ctx.session,
        AssetRelationship,
        {
            "tenant_id": ctx.tenant_id,
            "company_id": ctx.company_id,
            "investigation_id": ctx.investigation_id,
            "source_type": source_type,
            "source_id": str(source_id)[:120],
            "source_label": source_label[:300],
            "target_type": target_type,
            "target_id": str(target_id)[:120],
            "target_label": target_label[:300],
            "relationship": relationship,
            "evidence": evidence or {},
            "confidence": confidence,
        },
        ["company_id", "source_label", "relationship", "target_label"],
        ["source_id", "target_id", "source_type", "target_type", "evidence", "confidence", "investigation_id"],
    )


def add_timeline(ctx: CollectorContext, event_type: str, message: str, meta: dict[str, Any] | None = None) -> None:
    ctx.session.add(
        InvestigationTimeline(
            tenant_id=ctx.tenant_id,
            investigation_id=ctx.investigation_id,
            event_type=event_type,
            message=message[:1000],
            meta=meta or {},
        )
    )


def require_active(ctx: CollectorContext, what: str) -> None:
    if ctx.scope_mode != "active":
        raise NotConfigured(
            f"{what} was not run because active probing was not authorized for this investigation.",
            meta={"reason": "not_authorized", "scope_mode": ctx.scope_mode},
        )
